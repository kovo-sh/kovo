/**
 * stale-sweep-baselines: takes deleted paths out of the `scripts/*-baseline.json` ratchets, as text edits.
 *
 * Only two shapes are an entry of a path: an object key equal to it, and an array string equal to it (any depth). Any
 * other mention is reported as `odd`, so the planner holds the script instead of guessing what the entry means.
 */
import ts from 'typescript-v6'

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

  const sf = ts.parseJsonText('baseline.json', text)
  const cuts: { from: number; to: number }[] = []
  const cutFrom = (list: ts.NodeArray<ts.Node>, isGone: (node: ts.Node) => boolean): void => {
    const kept = list.filter(node => !isGone(node))
    if (kept.length === list.length) return
    const last = kept.at(-1)
    // Entries before a kept one go up to the next entry; the rest go with the comma before them.
    for (const [i, node] of list.entries())
      if (isGone(node) && last && node.pos < last.pos)
        cuts.push({ from: node.getStart(sf), to: list[i + 1]!.getStart(sf) })
    const tail = last ? last.end : list.pos
    // An emptied container also loses its inner whitespace.
    const end = last ? list.at(-1)!.end : text.slice(list.end).search(/[\]}]/) + list.end
    if (end > tail) cuts.push({ from: tail, to: end })
  }
  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteral(node))
      for (const path of paths) if (names(node.text, path)) odd.add(path)
    const isGone = (child: ts.Node): boolean =>
      ts.isPropertyAssignment(child)
        ? ts.isStringLiteral(child.name) && gone.has(child.name.text)
        : ts.isStringLiteral(child) && gone.has(child.text)
    const list = ts.isObjectLiteralExpression(node)
      ? node.properties
      : ts.isArrayLiteralExpression(node)
        ? node.elements
        : null
    if (list === null) return void node.forEachChild(visit)
    cutFrom(list, isGone)
    for (const child of list) if (!isGone(child)) visit(child)
  }
  visit(sf)

  let out = text
  for (const { from, to } of cuts.sort((a, b) => b.from - a.from))
    out = out.slice(0, from) + out.slice(to)
  return { text: out, odd }
}
