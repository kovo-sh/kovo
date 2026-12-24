/**
 * C3 W0 F4: the `(method, segment count)`-indexed join from a concrete wire path the id normalizer leaves literal (a
 * slug, handle, email or date: `/orgs/acme/repos/core`) to the declared-spec write templates it instantiates
 * (`DELETE /orgs/{org}/repos/{repo}`).
 *
 * Residual Heuristic (Debt): a path alone cannot tell a slug from an undeclared literal route (`/users/search` also
 * matches `/users/{id}`), so a match here only joins and annotates; it NEVER retires a template from `unprobedRoutes`.
 * Delete once the runtime's own router table can be introspected.
 */
import { isPlaceholderSegment } from '../../core/coverage/obligation-priority.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { matchesTemplate } from '../../core/url/route-shape.ts'

/** Declared write ops (`METHOD /template`) by `METHOD <segment count>`, and which paths the spec itself declares. */
export interface DeclaredTemplateIndex {
  readonly writes: ReadonlyMap<string, readonly string[]>
  readonly methods: ReadonlySet<string>
  readonly isDeclaredPath: (pathTemplate: string) => boolean
}

const splitOp = (op: string): readonly [method: string, path: string] => {
  const at = op.indexOf(' ')
  return [op.slice(0, Math.max(0, at)), op.slice(at + 1)]
}

const segmentsOf = (path: string): string[] => path.split('/').filter(Boolean)

/** A same-origin REST path: a cross-origin or `?dispatch` / `#protocol-op` multiplexed key names no plain template. */
const isPlainPath = (path: string): boolean =>
  path.startsWith('/') && !path.includes('?') && !path.includes('#')

/** A template that can instantiate a slug: one placeholder, and one literal (a bare `/{a}/{b}` would match any path). */
const isJoinableTemplate = (path: string): boolean => {
  const segments = segmentsOf(path)
  return segments.some(isPlaceholderSegment) && !segments.every(isPlaceholderSegment)
}

/** Index the declared, parameterized state-changing rows of `unprobedRoutes` (a browser-observed path is no template). */
export function declaredTemplateIndexOf(
  unprobedRoutes: readonly string[],
  isDeclaredPath: (pathTemplate: string) => boolean,
): DeclaredTemplateIndex {
  const writes = new Map<string, string[]>()
  const methods = new Set<string>()
  for (const op of unprobedRoutes) {
    const [method, path] = splitOp(op)
    if (!isStateChangingMethod(method) || !isPlainPath(path)) continue
    if (!isJoinableTemplate(path) || !isDeclaredPath(path)) continue
    const key = `${method} ${segmentsOf(path).length}`
    writes.set(key, [...(writes.get(key) ?? []), op])
    methods.add(method)
  }
  return { writes, methods, isDeclaredPath }
}

/** A path the spec declares is that exact route, never a slug of a wider template. */
const isUndeclaredPath = (index: DeclaredTemplateIndex, path: string): boolean =>
  isPlainPath(path) && !index.isDeclaredPath(path)

/**
 * The unsent declared write ops an undeclared concrete read path instantiates: those on its own template and, for a
 * collection path, those on its item template (`/orgs/acme/repos` -> `DELETE /orgs/{org}/repos/{repo}`).
 */
export function matchDeclaredWriteSiblings(
  readPath: string,
  index: DeclaredTemplateIndex,
): string[] {
  if (!isUndeclaredPath(index, readPath)) return []
  const count = segmentsOf(readPath).length
  return [...index.methods].flatMap(method => [
    ...(index.writes.get(`${method} ${count}`) ?? []).filter(op =>
      matchesTemplate(splitOp(op)[1], readPath),
    ),
    ...(index.writes.get(`${method} ${count + 1}`) ?? []).filter(op => {
      const segments = segmentsOf(splitOp(op)[1])
      const parent = `/${segments.slice(0, -1).join('/')}`
      return isPlaceholderSegment(segments.at(-1)!) && matchesTemplate(parent, readPath)
    }),
  ])
}

/** The sent write ops whose undeclared concrete path instantiates one of `joined` (`sentAs`: a note, never a retirement). */
export function sentAsOf(
  joined: readonly string[],
  sentOps: readonly string[],
  index: DeclaredTemplateIndex,
): string[] {
  if (joined.length === 0) return []
  const wanted = new Set(joined)
  return sentOps.filter(sent => {
    const [method, path] = splitOp(sent)
    return (
      isUndeclaredPath(index, path) &&
      (index.writes.get(`${method} ${segmentsOf(path).length}`) ?? []).some(
        op => wanted.has(op) && matchesTemplate(splitOp(op)[1], path),
      )
    )
  })
}
