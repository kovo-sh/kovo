/**
 * Route-template slot matching (pure: no word lists, no app identifiers).
 *
 * `slotResolvedRouteKey` binds a concrete REST operation key (non-digit slug / channel segments are not folded to
 * `:id`) onto the ONE most specific extracted route template whose `:param` / `{param}` / `<param>` / `[param]` slots
 * fill those segments. An exact (shape-equal) route always wins; ties at the best specificity fail closed.
 */
/** Read operations (REST read verbs, GraphQL queries): never bind a sibling inference. */
// @syntactic-regex: REST read-method prefixes and the GraphQL query marker in operation keys.
export const READ_OPERATION_KEY_RE = /^(?:GET|HEAD|OPTIONS)\s|#gql:query:/i
// @syntactic-regex: Single-segment route placeholders, excluding bracketed catch-alls.
const PARAM_SEG_RE = /^(?::\w+|\{[^}/]+\}|<[^>/]+>|\[(?!\.\.\.)[^\]/]+\])$/
// @syntactic-regex: Canonical REST METHOD /path key without a query or fragment.
const REST_KEY_RE = /^([A-Za-z]+) (\/[^\s#?]*)$/
// @syntactic-regex: Split a URL path from its query or fragment.
const segs = (p: string): string[] => (p.split(/[?#]/, 1)[0] ?? '').split('/').filter(Boolean)
/** Parameter-name-agnostic shape of a REST route template (`/a/{x}` and `/a/:y` are one route). */
const shapeOf = (route: string): string =>
  route
    .trim()
    .split('/')
    .map(s => (PARAM_SEG_RE.test(s) ? ':' : s))
    .join('/')
/** Literal-segment specificity of `template` when its slots fill the concrete REST `key`, else `-1`. */
export function routeSlotSpecificity(template: string, key: string): number {
  const t = REST_KEY_RE.exec(template.trim())
  const k = REST_KEY_RE.exec(key.trim())
  if (!t || !k || t[1]!.toUpperCase() !== k[1]!.toUpperCase()) return -1
  const ts = segs(t[2]!)
  const ks = segs(k[2]!)
  if (ts.length !== ks.length) return -1
  let literal = 0
  for (let i = 0; i < ts.length; i += 1) {
    if (PARAM_SEG_RE.test(ts[i]!)) continue
    if (ts[i] !== ks[i]) return -1
    literal += 1
  }
  return literal
}

/**
 * Route template a concrete REST key binds to: `key` itself when any extracted route matches it exactly (`exact`),
 * else the unique most specific slot-matching template, else `key` (no match, or an ambiguous tie: fail closed).
 */
export function slotResolvedRouteKey(
  key: string,
  routes: Iterable<string>,
  exact: (route: string) => boolean,
): string {
  if (!REST_KEY_RE.test(key.trim())) return key
  let best = -1
  const top = new Map<string, string>()
  for (const route of routes) {
    if (exact(route)) return key
    const score = routeSlotSpecificity(route, key)
    if (score < 0 || score < best) continue
    if (score > best) top.clear()
    best = score
    top.set(shapeOf(route), route.trim())
  }
  return top.size === 1 ? [...top.values()][0]! : key
}
