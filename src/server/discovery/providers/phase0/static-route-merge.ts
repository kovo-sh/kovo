/**
 * Static route bookkeeping for Phase 0: repo-relative code locations and the deterministic
 * `(METHOD, pathTemplate)` dedupe of declared static routes (GraphQL SDL operations).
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

/** Dedupe static routes by `(METHOD, pathTemplate)`; the first occurrence wins. */
export function dedupeStaticRoutes(routes: readonly StaticExtractedRoute[]): {
  routes: StaticExtractedRoute[]
  duplicates: number
} {
  const merged: StaticExtractedRoute[] = []
  const seen = new Set<string>()
  let duplicates = 0
  for (const route of routes) {
    const key = `${route.method.toUpperCase()}|${route.pathTemplate}`
    if (seen.has(key)) {
      duplicates += 1
      continue
    }
    seen.add(key)
    merged.push({ ...route, extraction: route.extraction ?? 'regex' })
  }
  return { routes: merged, duplicates }
}
