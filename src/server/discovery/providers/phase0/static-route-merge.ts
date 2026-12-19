/**
 * Static route bookkeeping for Phase 0: repo-relative code locations of declared static routes (GraphQL SDL
 * operations).
 */
import { repoQualifiedPath, repoRelativeCodeLocation } from '../code-routes.ts'
import type { StaticExtractedRoute } from './types.ts'

export function withRepoRelativeCodeLocations<T extends { routes: StaticExtractedRoute[] }>(
  extracted: T,
  mountedRepos: readonly string[],
): T {
  return {
    ...extracted,
    routes: extracted.routes.map(r => ({
      ...r,
      codeLocation: {
        ...r.codeLocation,
        ...repoRelativeCodeLocation(repoQualifiedPath(r.codeLocation), mountedRepos),
      },
    })),
  }
}
