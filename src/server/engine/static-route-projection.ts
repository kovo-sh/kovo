/**
 * Repo-level static projection: the repo Server Action parameter shapes (`extractServerActionParamShapesFromRepo`).
 *
 * The run session (`orchestration/session-static-surface.ts`) builds it once per run and holds it for the session's
 * lifetime, so every consumer that pairs Server Actions from the same repo (session pairing and the matrix sweep via
 * `enrichMatrixSweepRoutes`) reads the held projection instead of re-walking the workspace. Outside a session (unit
 * harnesses) the same builder runs on demand. HTTP routes come from the session's declared-spec route IR and
 * observed wire traffic, never from a host-side framework route harvester.
 */
import {
  extractServerActionParamShapesFromRepo,
  type ServerActionParamShape,
} from './next-action-hydrate.ts'

export interface StaticRouteProjection {
  readonly serverActionShapes: readonly ServerActionParamShape[]
}

/** Build the projection for `repoDir` (advisory: an unreadable workspace degrades to an empty projection). */
function buildStaticRouteProjection(repoDir: string): StaticRouteProjection {
  let serverActionShapes: ServerActionParamShape[] = []
  try {
    serverActionShapes = extractServerActionParamShapesFromRepo(repoDir)
  } catch {
    /* advisory */
  }
  return { serverActionShapes }
}

/** Session-held projections by repo dir (ref-counted: concurrent runs over one repo share one projection). */
const held = new Map<string, { readonly projection: StaticRouteProjection; holders: number }>()

/**
 * Acquire the projection for `repoDir` for one session: reuses a projection another open session already holds (one
 * walk per repo), else builds and holds it. `release` (idempotent) drops the hold once the session closes.
 */
export function acquireStaticRouteProjection(repoDir: string): {
  readonly projection: StaticRouteProjection
  readonly release: () => void
} {
  let entry = held.get(repoDir)
  if (entry) entry.holders += 1
  else {
    entry = { projection: buildStaticRouteProjection(repoDir), holders: 1 }
    held.set(repoDir, entry)
  }
  let released = false
  const release = (): void => {
    if (released) return
    released = true
    const cur = held.get(repoDir)
    if (cur && --cur.holders <= 0) held.delete(repoDir)
  }
  return { projection: entry.projection, release }
}

/** The session-held projection for `repoDir`, or a fresh build when no open session holds one. */
export function staticRouteProjectionFor(repoDir: string): StaticRouteProjection {
  return held.get(repoDir)?.projection ?? buildStaticRouteProjection(repoDir)
}
