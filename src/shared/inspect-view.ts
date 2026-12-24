/**
 * Pure rules the `kovo inspect serve` server (run picker, full-DB overlay coverage) and its dev-mode UI (Autopsy button,
 * expected-target row badge) share, so both sides always name the same worker and match the same exchanges.
 */

/** The worker an autopsy opens on: the most turns used, the earliest listed on a tie; `null` for a run without workers. */
export function primaryWorkerOf<T extends { readonly turnsUsed: number }>(
  workers: readonly T[],
): T | null {
  return workers.reduce<T | null>(
    (best, w) => (best === null || w.turnsUsed > best.turnsUsed ? w : best),
    null,
  )
}

const isParamSegment = (segment: string): boolean => segment.length > 1 && segment.startsWith(':')

/** Whether `template` covers `path` segment by segment: a `:param` takes one non-empty segment, the rest match exactly. */
export function routeTemplateCovers(template: string, path: string): boolean {
  const ts = template.split('/')
  const ps = path.split('/')
  return (
    ts.length === ps.length &&
    ts.every((t, i) => t === ps[i] || (isParamSegment(t) && ps[i] !== ''))
  )
}

export const originOf = (raw: string): string => (URL.canParse(raw) ? new URL(raw).origin : raw)

interface HttpTarget {
  readonly method: string
  readonly pathAndQuery: string
}

function splitQuery(pathAndQuery: string): { path: string; query: string | null } {
  const at = pathAndQuery.indexOf('?')
  return at < 0
    ? { path: pathAndQuery, query: null }
    : { path: pathAndQuery.slice(0, at), query: pathAndQuery.slice(at + 1) }
}

/**
 * Whether a recorded exchange reaches an overlay expected target: same method, a path the target's (possibly `:param`)
 * path covers, the same origin when the target names one, and the exact query when the target names one.
 */
export function targetMatchesExchange(
  target: HttpTarget & { readonly origin: string | null },
  exchange: HttpTarget & { readonly origin: string },
): boolean {
  if (target.method !== exchange.method) return false
  if (target.origin !== null && originOf(target.origin) !== originOf(exchange.origin)) return false
  const t = splitQuery(target.pathAndQuery)
  const x = splitQuery(exchange.pathAndQuery)
  return (t.query === null || t.query === x.query) && routeTemplateCovers(t.path, x.path)
}

/** File name of an overlay source anchor (`src/notes.ts:42`, `src/notes.ts#L42` -> `notes.ts`), `''` when it has none. */
export const sourceAnchorBasename = (anchor: string): string =>
  anchor.split('#', 1)[0]!.split(':', 1)[0]!.split('/').at(-1)!.trim()

const isFileNameChar = (c: string | undefined): boolean =>
  c !== undefined && (c === '_' || c === '-' || c === '$' || /[\p{L}\p{N}]/u.test(c))

/** Whether `text` names `file` as a whole file name (`notes.ts`, never inside `footnotes.ts` or `notes.tsx`). */
export function textNamesFile(text: string, file: string): boolean {
  if (file === '') return false
  for (let at = text.indexOf(file); at >= 0; at = text.indexOf(file, at + 1)) {
    const [before, after] = [text[at - 1], text[at + file.length]]
    const extended =
      isFileNameChar(after) || (after === '.' && isFileNameChar(text[at + file.length + 1]))
    if (!isFileNameChar(before) && before !== '.' && !extended) return true
  }
  return false
}
