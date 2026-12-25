/**
 * P25-1: a canonical-path redirect of a write is NOT a Post-Redirect-Get. A server that canonicalizes a request path
 * (a locale / mount prefix, `POST /123/items/add/ -> 302 /en/123/items/add/`, or a trailing-slash / case-only fold,
 * `POST /notes -> 302 /notes/`) answers BEFORE routing: the write never ran and its body was dropped, so the 302 / 303
 * names no committed object. Pure URL algebra over the recorded request target and the resolved `Location`; zero I/O.
 */

/** Lowercased path with trailing slashes folded (`/` stays `/`): the redirect-path comparison plane. */
export function normRedirectPath(p: string): string {
  let end = p.length
  while (end > 0 && p.charCodeAt(end - 1) === 0x2f) end--
  return end > 0 ? p.slice(0, end).toLowerCase() : '/'
}

/**
 * `target` (an already-resolved same-origin `Location`) only canonicalizes the origin-form `pathAndQuery` sent on
 * `origin`: the query is byte-identical and EITHER the request path is a strict `/`-bounded suffix of the target path
 * (a prefix was prepended) OR both fold to the same path while the raw paths differ (trailing slash / case). The root
 * path `/`, a missing / non-origin-form target, or another origin is never a canonical move. Exact same-path bounces
 * (`POST /notes -> 303 /notes`, `303 ?saved=1`) stay PRG.
 */
export function isCanonicalPathMove(
  pathAndQuery: string | null | undefined,
  origin: URL,
  target: URL,
): boolean {
  if (typeof pathAndQuery !== 'string' || !pathAndQuery.startsWith('/')) return false
  if (pathAndQuery.startsWith('//')) return false
  const request = URL.parse(pathAndQuery, origin)
  if (!request || request.origin !== origin.origin || target.origin !== request.origin) return false
  if (target.search !== request.search) return false
  const reqPath = normRedirectPath(request.pathname)
  if (reqPath === '/') return false
  const locPath = normRedirectPath(target.pathname)
  if (locPath === reqPath) return target.pathname !== request.pathname
  // `reqPath` starts with `/`, so a suffix match always lands on a segment boundary of `locPath`.
  return locPath.length > reqPath.length && locPath.endsWith(reqPath)
}
