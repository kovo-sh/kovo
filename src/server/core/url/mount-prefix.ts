/**
 * Observed live mount / context-path prefixes of a deployed app (`/app-ctx` in `/app-ctx/api/v1/items`), inferred from
 * wire facts only: live same-origin path shapes, attested persona auth pathnames, and the same-origin landing path of
 * the root `GET /` redirect. Pure literal-segment arithmetic: no regex, no framework vocabulary, no config parser.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { normalizeRouteShape } from '../coverage/obligation-priority.ts'

/**
 * One piece of base-prefix evidence: a live non-404 same-origin path shape, an attested persona auth pathname, the
 * same-origin path the root `GET /` redirected to, the operator target URL's own non-root pathname, or the health
 * pathname a host health check saw the target answer on (`recordOriginBootFacts`).
 */
export type MountPrefixEvidence =
  | { readonly kind: 'live_shape'; readonly path: string }
  | { readonly kind: 'auth_path'; readonly path: string }
  | { readonly kind: 'root_redirect'; readonly path: string }
  | { readonly kind: 'target_path'; readonly path: string }
  | { readonly kind: 'health_path'; readonly path: string }

/** Distinct live shapes a leading literal run must explain before it is the dominant base prefix. */
const MIN_DOMINANT_MOUNT_MATCHES = 3

/** Share of the distinct live shapes a leading literal run must explain before it is the dominant base prefix. */
const MIN_DOMINANT_LIVE_SHARE = 0.6

/** Literal pathname segments of a same-origin path (query / fragment dropped), every object id folded to `{id}`. */
function shapeSegmentsOf(path: string): string[] {
  return normalizeRouteShape(new URL(path, 'http://localhost').pathname).split('/').filter(Boolean)
}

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
 * The mount prefix a same-origin root redirect landed under: its first segment when that segment is a literal (never
 * an object id) AND the path continues past it (`/app-ctx/`, `/app-ctx/login` -> `/app-ctx`). A bare leaf
 * (`/login`) names a page, not a mount: `null`.
 */
export function rootRedirectMountPrefix(finalPathAndQuery: string): string | null {
  if (!finalPathAndQuery.startsWith('/') || finalPathAndQuery.startsWith('//')) return null
  const pathname = new URL(finalPathAndQuery, 'http://localhost').pathname
  const segs = shapeSegmentsOf(pathname)
  const first = segs[0]
  if (first === undefined || first === '{id}') return null
  const continues = segs.length >= 2 || pathname.endsWith('/')
  return continues ? `/${first}` : null
}

/**
 * Observed live base / mount prefixes, from wire facts only: the dominant leading literal run of the distinct live
 * same-origin shapes (`dominantLiveRunOf`), then each attested auth pathname's directory with `>= 2` literal segments
 * before its leaf (`/ctx/api/v1/auth` -> `/ctx/api/v1`), then each root-redirect mount (`rootRedirectMountPrefix`), then
 * the leading literal run of each operator target pathname (`/app-ctx/` -> `/app-ctx`), then each host-recorded health
 * pathname's literal directory before its leaf (`/app-ctx/health` -> `/app-ctx`; a root leaf `/health` names no mount).
 * Query and fragment never reach a prefix; a cross-origin (`//host`) or relative path is skipped.
 */
export function inferObservedLiveMountPrefixes(evidence: Iterable<MountPrefixEvidence>): string[] {
  const shapes = new Set<string>()
  const authDirs = new Set<string>()
  const redirects = new Set<string>()
  const targets = new Set<string>()
  const healthDirs = new Set<string>()
  for (const e of evidence) {
    if (!e.path.startsWith('/') || e.path.startsWith('//')) continue
    switch (e.kind) {
      case 'live_shape':
        shapes.add(`/${shapeSegmentsOf(e.path).join('/')}`)
        break
      case 'auth_path': {
        const dir = shapeSegmentsOf(e.path).slice(0, -1)
        if (dir.length >= 2 && !dir.includes('{id}')) authDirs.add(`/${dir.join('/')}`)
        break
      }
      case 'root_redirect': {
        const prefix = rootRedirectMountPrefix(e.path)
        if (prefix !== null) redirects.add(prefix)
        break
      }
      case 'target_path': {
        const segs = shapeSegmentsOf(e.path)
        const literal = segs.slice(0, segs.includes('{id}') ? segs.indexOf('{id}') : segs.length)
        if (literal.length > 0) targets.add(`/${literal.join('/')}`)
        break
      }
      case 'health_path': {
        const dir = shapeSegmentsOf(e.path).slice(0, -1)
        const literal = dir.slice(0, dir.includes('{id}') ? dir.indexOf('{id}') : dir.length)
        if (literal.length > 0) healthDirs.add(`/${literal.join('/')}`)
        break
      }
      default:
        assertNever(e, 'MountPrefixEvidence')
    }
  }
  const live = dominantLiveRunOf(shapes)
  return [
    ...new Set([
      ...(live === null ? [] : [live]),
      ...authDirs,
      ...redirects,
      ...targets,
      ...healthDirs,
    ]),
  ]
}

/**
 * Every leading ancestor of each prefix, shallowest first and deduplicated in first-seen order
 * (`/app-ctx/api/v1` -> `/app-ctx`, `/app-ctx/api`, `/app-ctx/api/v1`). Pure segment arithmetic.
 */
export function expandMountPrefixAncestors(prefixes: Iterable<string>): string[] {
  const out = new Set<string>()
  for (const prefix of prefixes) {
    const segs = prefix.split('/').filter(Boolean)
    for (let i = 1; i <= segs.length; i++) out.add(`/${segs.slice(0, i).join('/')}`)
  }
  return [...out]
}
