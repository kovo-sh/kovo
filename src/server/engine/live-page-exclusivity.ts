/**
 * C62 closed-world page exclusivity of the live role-denial ledger (`layer: engine`, run-scoped, pure).
 *
 * A rendered `GET` page route is `routeExclusiveVerified` ONLY from a closed-world source: the Phase-0 Next.js
 * Server Action manifest (`runtimeServerActions`, the same input `extractPolicyModel` binds) proves a bijection on
 * the request's origin: exactly one manifest route pattern matches the page path, that route registers exactly one
 * action id, and that action id is registered on that route only. Crawl / HTML absence never proves exclusivity, and
 * an origin whose manifest holds an action without a page route is not closed (nothing on it is exclusive).
 */
import type { RuntimeServerAction } from './probing-helpers.ts'

/** `true` only for a `GET` page route the closed-world manifest proves exclusive (absent / unknown => `false`). */
export type ClosedWorldPageExclusivity = (
  origin: string,
  method: string,
  pathAndQuery: string,
) => boolean

const normOrigin = (o: string): string => o.trim().toLowerCase().replace(/\/+$/, '')
const segmentsOf = (path: string): readonly string[] =>
  (path.split('#')[0]!.split('?')[0] ?? '').split('/').filter(Boolean)

/** Next App Router pattern match: `[x]` = one segment, `[...x]` = one or more, `[[...x]]` = zero or more. */
function routeMatches(pattern: readonly string[], path: readonly string[]): boolean {
  for (let i = 0; i < pattern.length; i++) {
    const p = pattern[i]!
    if (p.startsWith('[[...') && p.endsWith(']]')) return i === pattern.length - 1
    if (p.startsWith('[...') && p.endsWith(']')) return i === pattern.length - 1 && path.length > i
    if (i >= path.length) return false
    if (p.startsWith('[') && p.endsWith(']')) continue
    if (p !== path[i]) return false
  }
  return pattern.length === path.length
}

interface OriginManifest {
  readonly routeActions: Map<string, Set<string>>
  readonly actionRoutes: Map<string, Set<string>>
  closed: boolean
}

/** Closed-world exclusivity over the Phase-0 Next Server Action manifest (empty manifest => nothing exclusive). */
export function deriveClosedWorldPageExclusivity(
  manifest: readonly RuntimeServerAction[],
): ClosedWorldPageExclusivity {
  const byOrigin = new Map<string, OriginManifest>()
  for (const a of manifest) {
    const origin = normOrigin(a.origin)
    const m = byOrigin.get(origin) ?? {
      routeActions: new Map(),
      actionRoutes: new Map(),
      closed: true,
    }
    byOrigin.set(origin, m)
    const route = (a.pageRoute ?? a.pagePath ?? '').trim()
    const id = a.actionId.trim().toLowerCase()
    if (!route || !route.startsWith('/') || !id) {
      m.closed = false
      continue
    }
    const key = `/${segmentsOf(route).join('/')}`
    m.routeActions.set(key, (m.routeActions.get(key) ?? new Set()).add(id))
    m.actionRoutes.set(id, (m.actionRoutes.get(id) ?? new Set()).add(key))
  }
  return (origin, method, pathAndQuery) => {
    const m = byOrigin.get(normOrigin(origin))
    if (!m?.closed || method.trim().toUpperCase() !== 'GET') return false
    const path = segmentsOf(pathAndQuery)
    const routes = [...m.routeActions.keys()].filter(r => routeMatches(segmentsOf(r), path))
    if (routes.length !== 1) return false
    const ids = m.routeActions.get(routes[0]!)!
    if (ids.size !== 1) return false
    return m.actionRoutes.get([...ids][0]!)!.size === 1
  }
}
