/**
 * Observed live mount / context-path prefixes of a deployed app (`/app-ctx` in `/app-ctx/api/v1/items`), inferred from
 * wire facts only: live same-origin path shapes, attested persona auth pathnames, and the same-origin landing path of
 * the root `GET /` redirect. Pure literal-segment arithmetic: no regex, no framework vocabulary, no config parser.
 *
 * Residual Heuristic (Debt; delete with `RUNTIME_DECLARED_SPEC_PATH_TABLE`): the dominance thresholds only pick where the
 * served-spec probe looks (`inferSpecProbeMountPrefixes`, `expandMountPrefixAncestors`); no operation is re-keyed by one.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { normalizeRouteShape, type NumericMount } from '../coverage/obligation-priority.ts'
import { isNumericSegment } from './id-segment-shape.ts'
import { isPlaceholderSegment } from './route-template.ts'

/**
 * One piece of base-prefix evidence: a live non-404 same-origin path shape, an attested persona auth pathname, or
 * the same-origin path the root `GET /` redirected to.
 */
export type MountPrefixEvidence =
  | { readonly kind: 'live_shape'; readonly path: string }
  | { readonly kind: 'auth_path'; readonly path: string }
  | { readonly kind: 'root_redirect'; readonly path: string }

/** Distinct live shapes a leading literal run must explain before it is the dominant base prefix. */
const MIN_DOMINANT_MOUNT_MATCHES = 3

/** Share of the distinct live shapes a leading literal run must explain before it is the dominant base prefix. */
const MIN_DOMINANT_LIVE_SHARE = 0.6

/** Whether `count` of `total` distinct live shapes is a dominant share. */
const isDominant = (count: number, total: number): boolean =>
  count >= MIN_DOMINANT_MOUNT_MATCHES && count >= total * MIN_DOMINANT_LIVE_SHARE

const pathnameOf = (path: string): string => new URL(path, 'http://localhost').pathname

/** Pathname segments of a same-origin path (query / fragment dropped), every object id past `mount` folded to `{id}`. */
function shapeSegmentsOf(path: string, mount: NumericMount): string[] {
  return normalizeRouteShape(pathnameOf(path), mount).split('/').filter(Boolean)
}

/** One live path: its raw pathname segments, whether it ends in `/`, and its fully folded shape. */
interface LivePath {
  readonly segs: readonly string[]
  readonly directory: boolean
  readonly shape: string
}

/** The numeric mount of one route group, and whether source spells two or more of its routes past it ({@link spelledPast}). */
interface GroupMount {
  readonly mount: NumericMount
  readonly spelledBySource: boolean
}

/**
 * The numeric mount every member of one top-level route group runs through, else `null`. Walks the segments all members
 * share down to the first numeric one. A slot whose value varies, a member that stops above the slot (a collection) or
 * on it (`/items/17`: a leaf record; `/17/` is a mount's landing directory) proves a record id, never a mount.
 * A literal beside the number (`/en/login` beside `/en/123/users`, `/items/recent` beside `/items/17/notes`) fits both, so
 * there the source decides (`spelledPast`).
 */
function sharedNumericMountOf(
  group: readonly LivePath[],
  source: SourceSpellings,
): GroupMount | null {
  const run: string[] = []
  let members = group
  for (;;) {
    const depth = run.length
    const slot = members.map(m => m.segs[depth])
    if (slot.some(s => s === undefined)) return null
    const values = [...new Set(slot.flatMap(s => (s && !isPlaceholderSegment(s) ? [s] : [])))]
    const ids = values.filter(s => normalizeRouteShape(`/${s}`) === '/{id}')
    const [value, ...others] = ids.length === 0 ? values : ids
    if (value === undefined || others.length > 0) return null
    run.push(value)
    if (values.length > 1) members = members.filter(({ segs }) => isMountSlot(segs[depth]!, run))
    if (isNumericSegment(value)) break
    if (slot.some(s => s !== value) || normalizeRouteShape(`/${value}`) === '/{id}') return null
  }
  const leaves = members.filter(m => m.segs.length === run.length)
  // A folded template drops the trailing slash, so a bare `/:id` is the landing directory only beside a concrete `/17/`.
  const landing = leaves.some(m => m.directory)
  const isRecord = (m: LivePath): boolean =>
    !m.directory && !(landing && isPlaceholderSegment(m.segs.at(-1)!))
  if (leaves.some(isRecord)) return null
  const spelledBySource = spelledPast(members, run.length, source)
  return members.length === group.length || spelledBySource ? { mount: run, spelledBySource } : null
}

/** Whether a segment at the numeric slot of `mount` is its number, concrete or folded. */
const isMountSlot = (segment: string, mount: NumericMount): boolean =>
  segment === mount.at(-1) || isPlaceholderSegment(segment)

/** The shapes source spells its routes with: `declared`, and of those the `unserved` ones no live path has. */
interface SourceSpellings {
  readonly declared: ReadonlySet<string>
  readonly unserved: ReadonlySet<string>
}

/** Source routes that must reappear past a number before it is a mount: one shared suffix alone names none. */
const MIN_SPELLED_PAST = 2

/**
 * Whether source spells the live paths from `depth` on (`/users` for `/en/123/users`), and never the whole path, which would
 * make the number its own parameter (`/items/:id/notes`). A spelling the app serves as it stands is a route of its own.
 */
function spelledPast(
  members: readonly LivePath[],
  depth: number,
  source: SourceSpellings,
): boolean {
  const tails = members
    .filter(m => !source.declared.has(m.shape))
    .map(m => normalizeRouteShape(`/${m.segs.slice(depth).join('/')}`))
    .filter(t => source.unserved.has(t) && t.split('/').some(s => s !== '' && s !== '{id}'))
  return new Set(tails).size >= MIN_SPELLED_PAST
}

/**
 * The invariant numeric mount of the live paths (`/1/api/items`, `/1/users/7` -> `['1']`), else `[]`: every live path under
 * its top-level segment runs through it, but for the literal ones source tells apart (`sharedNumericMountOf`), and either a
 * dominant share of the distinct live shapes continues past it, or source itself spells two or more routes past it, however
 * many other pages the app has. Two such groups name no one mount.
 * Only the first numeric segment qualifies, so record ids
 * after the mount always fold. `sourceTemplates` are the routes as source spells them (none: the wire alone decides).
 */
export function observedNumericMountOf(
  livePaths: Iterable<string>,
  sourceTemplates: Iterable<string>,
): NumericMount {
  const byRoot = new Map<string, LivePath[]>()
  const shapes = new Set<string>()
  for (const path of livePaths) {
    const pathname = pathnameOf(path)
    const segs = pathname.split('/').filter(Boolean)
    const shape = normalizeRouteShape(pathname)
    shapes.add(shape)
    const root = shape.split('/')[1]!
    const group = byRoot.get(root) ?? []
    byRoot.set(root, group)
    group.push({ segs, directory: pathname.endsWith('/'), shape })
  }
  const declared = new Set(Array.from(sourceTemplates, t => normalizeRouteShape(t)))
  const source = { declared, unserved: new Set([...declared].filter(s => !shapes.has(s))) }
  const spelled: NumericMount[] = []
  for (const members of byRoot.values()) {
    const shared = sharedNumericMountOf(members, source)
    if (shared === null) continue
    const { mount, spelledBySource } = shared
    const past = new Set(
      members
        .filter(m => m.segs.length > mount.length && isMountSlot(m.segs[mount.length - 1]!, mount))
        .map(m => m.shape),
    )
    if (isDominant(past.size, shapes.size)) return mount
    if (spelledBySource) spelled.push(mount)
  }
  const [only, ...others] = spelled
  return only === undefined || others.length > 0 ? [] : only
}

/**
 * A served path as evidence of a numeric mount: concrete through its first number, every id past it folded
 * (`/v2/101/items/42` -> `/v2/101/items/{id}`). `null`: no number, or another id ahead of it. A path that ends on the number
 * keeps its trailing slash, which tells a mount's landing directory from a record (`sharedNumericMountOf`).
 */
export function numericSlotPathOf(path: string): string | null {
  const segs = path.split('/').filter(Boolean)
  const at = segs.findIndex(s => normalizeRouteShape(`/${s}`) === '/{id}')
  if (at < 0 || !isNumericSegment(segs[at]!)) return null
  const shape = normalizeRouteShape(path, segs.slice(0, at + 1))
  return at === segs.length - 1 && path.endsWith('/') ? `${shape}/` : shape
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
    const next = [...byChild].find(([, m]) => isDominant(m.length, total))
    if (next === undefined) break
    run.push(next[0])
    members = next[1]
  }
  return run.length === 0 ? null : `/${run.join('/')}`
}

/**
 * The mount prefix a same-origin root redirect landed under: its first segment when that segment is a literal (never
 * an object id) AND the path continues past it (`/app-ctx/`, `/app-ctx/login` -> `/app-ctx`). A bare leaf
 * (`/login`) names a page, not a mount: `null`. A redirect into the observed numeric `mount` names that whole mount.
 */
export function rootRedirectMountPrefix(
  finalPathAndQuery: string,
  mount: NumericMount = [],
): string | null {
  if (!finalPathAndQuery.startsWith('/') || finalPathAndQuery.startsWith('//')) return null
  const pathname = pathnameOf(finalPathAndQuery)
  const segs = shapeSegmentsOf(pathname, mount)
  const first = segs[0]
  if (first === undefined || first === '{id}') return null
  const continues = segs.length >= 2 || pathname.endsWith('/')
  if (!continues) return null
  const underMount = mount.length > 0 && mount.every((m, i) => segs[i] === m)
  return `/${underMount ? mount.join('/') : first}`
}

/**
 * Whether a redirect from `template` to `target` (same-origin route templates) only put literal mount segments in front
 * of it (`/admin/users` -> `/en/admin/users`): the app's own word that both spell one route. No prefix is inferred, so
 * a route nobody sent is never matched. A parameter in front (`/orgs/:id/users`) names another resource, not a mount,
 * unless it is the folded number of the observed numeric `mount` (`/en/:id/users` under `/en/123`).
 */
export function isMountRedirect(
  template: string,
  target: string,
  mount: NumericMount = [],
): boolean {
  if (template === '/' || !target.startsWith('/') || !target.endsWith(template)) return false
  const prefix = target.slice(0, -template.length)
  // The shape spells the mount's own slot as its number; any other parameter stays one.
  const isMount = mount.length > 0 && shapeSegmentsOf(prefix, mount).join('/') === mount.join('/')
  const segs = prefix.split('/').filter(Boolean)
  return isMount || (segs.length > 0 && !segs.some(isPlaceholderSegment))
}

/**
 * Observed live base / mount prefixes, from wire facts only: the dominant leading literal run of the distinct live
 * same-origin shapes (`dominantLiveRunOf`), then each attested auth pathname's directory with `>= 2` literal segments
 * before its leaf (`/ctx/api/v1/auth` -> `/ctx/api/v1`), then each root-redirect mount (`rootRedirectMountPrefix`).
 * An invariant numeric mount of the live paths (`observedNumericMountOf`) counts as literal in every one of them.
 * Query and fragment never reach a prefix; a cross-origin (`//host`) or relative path is skipped.
 */
export function inferObservedLiveMountPrefixes(evidence: Iterable<MountPrefixEvidence>): string[] {
  const sameOrigin = [...evidence].filter(e => e.path.startsWith('/') && !e.path.startsWith('//'))
  const mount = observedNumericMountOf(
    sameOrigin.filter(e => e.kind === 'live_shape').map(e => e.path),
    [],
  )
  const shapes = new Set<string>()
  const authDirs = new Set<string>()
  const redirects = new Set<string>()
  for (const e of sameOrigin) {
    switch (e.kind) {
      case 'live_shape':
        shapes.add(`/${shapeSegmentsOf(e.path, mount).join('/')}`)
        break
      case 'auth_path': {
        const dir = shapeSegmentsOf(e.path, mount).slice(0, -1)
        if (dir.length >= 2 && !dir.includes('{id}')) authDirs.add(`/${dir.join('/')}`)
        break
      }
      case 'root_redirect': {
        const prefix = rootRedirectMountPrefix(e.path, mount)
        if (prefix !== null) redirects.add(prefix)
        break
      }
      default:
        assertNever(e, 'MountPrefixEvidence')
    }
  }
  const live = dominantLiveRunOf(shapes)
  return [...new Set([...(live === null ? [] : [live]), ...authDirs, ...redirects])]
}

/**
 * Disjoint multi-segment subtrees of the live paths (`/svc-a/api/...` beside `/svc-b/api/...`), only when no live path is
 * a direct API route of `/`: every non-root shape opens with two literal segments and continues past them (one
 * `/users/{id}` or `/orders` names a root-mounted API, so nothing is returned). Per top-level segment, the leading
 * literal run all its shapes continue past, when it spans `>= 2` segments and explains `>= 3` distinct shapes: a plain
 * resource (`/users/a/b`, `/users/c/d`) shares one segment only and names no mount.
 */
function disjointLiveSubtreesOf(shapes: ReadonlySet<string>): string[] {
  const paths = [...shapes].map(s => s.split('/').filter(Boolean)).filter(s => s.length > 0)
  if (paths.some(s => s.length < 3 || s[0] === '{id}' || s[1] === '{id}')) return []
  const byRoot = new Map<string, string[][]>()
  for (const segs of paths) byRoot.set(segs[0]!, [...(byRoot.get(segs[0]!) ?? []), segs])
  return [...byRoot.values()].flatMap(members => {
    const run: string[] = []
    for (;;) {
      const depth = run.length
      const seg = members[0]![depth]
      const shared =
        seg !== undefined &&
        seg !== '{id}' &&
        members.every(m => m[depth] === seg && m.length > depth + 1)
      if (!shared) break
      run.push(seg)
    }
    return run.length >= 2 && members.length >= MIN_DOMINANT_MOUNT_MATCHES
      ? [`/${run.join('/')}`]
      : []
  })
}

/**
 * The prefixes a served-spec probe walks: every observed live mount prefix (`inferObservedLiveMountPrefixes`) plus the
 * disjoint live subtrees no single run dominates (`disjointLiveSubtreesOf`). Probe candidates only: never rendered as an
 * observed base prefix, never a mount projection.
 */
export function inferSpecProbeMountPrefixes(evidence: Iterable<MountPrefixEvidence>): string[] {
  const all = [...evidence]
  const live = all
    .filter(e => e.kind === 'live_shape' && e.path.startsWith('/') && !e.path.startsWith('//'))
    .map(e => e.path)
  const mount = observedNumericMountOf(live, [])
  const shapes = new Set(live.map(path => `/${shapeSegmentsOf(path, mount).join('/')}`))
  return [...new Set([...inferObservedLiveMountPrefixes(all), ...disjointLiveSubtreesOf(shapes)])]
}

/**
 * `path` as served under the mount `prefix`. The longest run of whole segments that ends the prefix and opens the path is
 * spelled once (`/x/api` + `/api/items` -> `/x/api/items`; a path already under the whole prefix stands as it is). The
 * path's trailing slash is kept; an empty or `/` prefix adds nothing.
 */
export function joinMountPath(prefix: string, path: string): string {
  const mount = prefix.split('/').filter(Boolean)
  const segs = (path.startsWith('/') ? path.slice(1) : path).split('/')
  const opensPath = (run: readonly string[]): boolean => run.every((seg, i) => seg === segs[i])
  const start = mount.findIndex((_, i) => opensPath(mount.slice(i)))
  return `/${[...(start < 0 ? mount : mount.slice(0, start)), ...segs].join('/')}`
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
