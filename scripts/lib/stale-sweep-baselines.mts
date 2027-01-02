/**
 * stale-sweep-baselines: takes deleted paths out of the `scripts/*-baseline.json` ratchets, as text edits.
 *
 * Only two shapes are an entry of a path: an object key equal to it, and an array string equal to it (any depth). Any
 * other mention is reported as `odd`, so the planner holds the script instead of guessing what the entry means.
 */
const BASELINE_FILE = /^scripts\/[^/]*-baseline\.json$/

/** Text of every baseline of a repo, by path. */
export const baselinesOf = (files: ReadonlyMap<string, string>): ReadonlyMap<string, string> =>
  new Map([...files].filter(([path]) => BASELINE_FILE.test(path)))

/** `text` names `path` itself, not a longer path that contains it. */
function names(text: string, path: string): boolean {
  for (let at = text.indexOf(path); at >= 0; at = text.indexOf(path, at + 1))
    if (!/[\w-]\/?$/.test(text.slice(0, at)) && !/^\.?[\w-]/.test(text.slice(at + path.length)))
      return true
  return false
}

export interface BaselineEdit {
  /** The input, byte for byte, when no entry matched. */
  readonly text: string
  /** Paths still named in a shape that is not an entry. */
  readonly odd: ReadonlySet<string>
}

/** One JSON value or `key: value` property, with its offsets in the text. */
interface JsonNode {
  readonly start: number
  readonly end: number
  /** A string's text, or a property's key. */
  readonly string: string | null
  /** Members of an object or array, with the offsets just inside its brackets. */
  readonly list: {
    readonly items: readonly JsonNode[]
    readonly from: number
    readonly to: number
  } | null
  readonly value: JsonNode | null
}

/** The nodes of `text`, which `JSON.parse` accepts. */
function jsonNodes(text: string): JsonNode {
  const tokens = [...text.matchAll(/"(?:[^"\\]|\\.)*"|[{}[\],:]|[^\s{}[\],:"]+/g)]
  let at = 0
  const read = (): JsonNode => {
    const { 0: token, index: start } = tokens[at++]!
    const end = start + token.length
    if (token !== '{' && token !== '[') {
      const string = token.startsWith('"') ? (JSON.parse(token) as string) : null
      if (string === null || tokens[at]?.[0] !== ':')
        return { start, end, string, list: null, value: null }
      at++
      const value = read()
      return { start, end: value.end, string, list: null, value }
    }
    const items: JsonNode[] = []
    while (!/^[\]}]$/.test(tokens[at]![0]))
      if (tokens[at]![0] === ',') at++
      else items.push(read())
    const close = tokens[at++]!.index
    return {
      start,
      end: close + 1,
      string: null,
      list: { items, from: end, to: close },
      value: null,
    }
  }
  return read()
}

export function dropBaselineEntries(text: string, gone: ReadonlySet<string>): BaselineEdit {
  const paths = [...gone].filter(path => text.includes(path))
  const odd = new Set<string>()
  if (paths.length === 0) return { text, odd }
  try {
    JSON.parse(text)
  } catch {
    // Not JSON, so nothing in it can be told apart as an entry.
    return { text, odd: new Set(paths) }
  }

  const cuts: { from: number; to: number }[] = []
  const isGone = (node: JsonNode): boolean => node.string !== null && gone.has(node.string)
  const visit = (node: JsonNode): void => {
    if (node.string !== null) for (const path of paths) if (names(node.string, path)) odd.add(path)
    if (node.value) visit(node.value)
    if (!node.list) return
    const { items, from, to } = node.list
    const kept = items.findLastIndex(item => !isGone(item))
    // Entries before a kept one go up to the next entry; the rest go with the comma before them.
    for (const [i, item] of items.entries())
      if (!isGone(item)) visit(item)
      else if (i < kept) cuts.push({ from: item.start, to: items[i + 1]!.start })
    // An emptied container also loses its inner whitespace.
    if (kept < 0 && items.length > 0) cuts.push({ from, to })
    else if (kept < items.length - 1) cuts.push({ from: items[kept]!.end, to: items.at(-1)!.end })
  }
  visit(jsonNodes(text))

  let out = text
  for (const { from, to } of cuts.sort((a, b) => b.from - a.from))
    out = out.slice(0, from) + out.slice(to)
  return { text: out, odd }
}
