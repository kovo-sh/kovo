/**
 * Track D3: the rows of a whole-lab scan the kernel's `actorLinked` can reach from one judged row (`layer: verify`).
 * `actorLinked` walks to a row it is given only when the row names a reached row's key, or a reached row names its key
 * (`rowKeySpellings`, `mayNameKey`: the kernel's own matcher before a catalog narrows it). Every other scanned row is
 * inert, so handing the kernel this closure alone gives the verdict the whole lab would, whatever the lab's size. A
 * foreign key into a column outside its parent's key is no edge here: the capture names its table in `omittedTables`.
 */
import { setImmediate as nextTurn } from 'node:timers/promises'
import type { DbRowObservation } from '../../host-db-snapshot-log.ts'
import { mayNameKey, rowKeySpellings } from '../../kernel/causal/db-row-actor-link.ts'
import { foldedId } from '../../kernel/causal/db-row-diff-parties.ts'
import { rowKey } from '../../runtime/lab/lab-db-seed-adoption-fk-walk.ts'

export type GrantClosure =
  | { readonly kind: 'complete'; readonly rows: readonly DbRowObservation[] }
  | { readonly kind: 'aborted' }

interface Node {
  readonly row: DbRowObservation
  /** Already read by the row's own capture (it may carry the walk on, but is never returned). */
  readonly captured: boolean
  readonly keys: readonly { readonly text: string; readonly folded: string }[]
  readonly cells: readonly { readonly text: string; readonly folded: string }[]
}

const nodeOf = (row: DbRowObservation, captured: boolean): Node => ({
  row,
  captured,
  keys: rowKeySpellings(row.pk).map(text => ({ text, folded: foldedId(text) })),
  cells: row.cells.flatMap(({ value: v }) =>
    v.kind === 'text' ? [{ text: v.spelling, folded: foldedId(v.spelling) }] : [],
  ),
})

/** `from` names `to`'s key: every `mayNameKey` match contains the folded key, so the fold only skips misses. */
const carriesKey = (from: Node, to: Node): boolean =>
  from.cells.some(c => to.keys.some(k => c.folded.includes(k.folded) && mayNameKey(c.text, k.text)))

/** The scanned rows reachable from `capture`'s rows, beside those `capture` read itself (module doc). */
export async function grantClosureOf(
  capture: {
    readonly rows: readonly DbRowObservation[]
    readonly links: readonly DbRowObservation[]
  },
  scanned: readonly DbRowObservation[],
  signal: AbortSignal,
): Promise<GrantClosure> {
  const read = new Set([...capture.rows, ...capture.links].map(rowKey))
  let pending = [
    ...capture.links.map(r => nodeOf(r, true)),
    ...scanned.filter(r => !read.has(rowKey(r))).map(r => nodeOf(r, false)),
  ]
  const reached: DbRowObservation[] = []
  const queue = capture.rows.map(r => nodeOf(r, true))
  for (let at = queue.shift(); at !== undefined; at = queue.shift()) {
    // Each step scans the whole lab once: the event loop (and an abort) gets a turn between steps.
    await nextTurn()
    if (signal.aborted) return { kind: 'aborted' }
    const rest: Node[] = []
    for (const n of pending) {
      if (!carriesKey(n, at) && !carriesKey(at, n)) {
        rest.push(n)
        continue
      }
      queue.push(n)
      if (!n.captured) reached.push(n.row)
    }
    pending = rest
  }
  return { kind: 'complete', rows: reached }
}
