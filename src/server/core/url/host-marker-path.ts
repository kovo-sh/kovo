/**
 * Route-path folds of host-owned values (pure core leaf): a planted host marker (`HOST_MARKER_RE`) or a segment the
 * host's own substitution / scrub rewrote reads `:id`, so no canary plaintext and no per-round mint handle ever names a
 * route. The kernel's `normalizePathTemplate` stays untouched: callers fold BEFORE they normalize.
 */
import { HOST_MARKER_RE } from '../../../domain/seed-recipe.ts'

const ID_MARKER = ':id'
/** Every host marker opens with this stem; `HOST_MARKER_RE` decides. */
const MARKER_STEM = 'kovo_'

/** `run` with the host marker it carries (at any offset, up to the run's end) replaced by `:id`. */
function foldMarkerRun(run: string): string {
  for (let i = run.indexOf(MARKER_STEM); i !== -1; i = run.indexOf(MARKER_STEM, i + 1))
    // @syntactic-regex: canary `HOST_MARKER_RE` — host-minted canary marker grammar
    if (HOST_MARKER_RE.test(run.slice(i))) return `${run.slice(0, i)}${ID_MARKER}`
  return run
}

// @syntactic-regex: canary `HOST_MARKER_RE` — maximal runs of the host marker alphabet
const foldMarkerRuns = (text: string): string => text.replace(/[A-Za-z0-9_-]+/g, foldMarkerRun)

/** `[pathname, query + fragment]` of a request path (the tail keeps its `?` / `#`). */
export function splitPathTail(path: string): readonly [string, string] {
  // @syntactic-regex: rfc RFC 3986 — the query / fragment delimiters
  const cut = path.search(/[?#]/)
  return cut === -1 ? [path, ''] : [path.slice(0, cut), path.slice(cut)]
}

/** Fold every host marker of a request path: a pathname segment carrying one reads `:id` whole, a query token in place. */
export function foldHostMarkers(path: string): string {
  const [pathname, tail] = splitPathTail(path)
  const segments = pathname.split('/').map(s => (foldMarkerRuns(s) === s ? s : ID_MARKER))
  return `${segments.join('/')}${foldMarkerRuns(tail)}`
}

/**
 * `sent` with every segment that differs from its `rewritten` counterpart folded to `:id`; `null` when the rewrite
 * changed the segment count (no sound alignment).
 */
export function foldRewrittenSegments(sent: string, rewritten: string): string | null {
  const other = rewritten.split('/')
  const segments = sent.split('/')
  if (segments.length !== other.length) return null
  return segments.map((seg, i) => (seg === other[i] ? seg : ID_MARKER)).join('/')
}
