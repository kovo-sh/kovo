/**
 * Track D3: the rows of a whole-lab scan the kernel's `actorLinked` can reach from one judged row (`layer: verify`).
 * `actorLinked` reads a row it is given only when `reachableFrontier` reaches it: the row carries a reached row's key, or
 * a reached row carries its key (`carriesToken`, the kernel's own matcher). Every other scanned row is inert, so handing
 * the kernel this closure alone gives the verdict the whole lab would, whatever the lab's size. The closure itself is
 * bounded by the snapshot row ceiling: past it the row's grants are not all read, so nothing is proved (fail closed).
 */
import { setImmediate as nextTurn } from 'node:timers/promises'
import { DB_ROW_SNAPSHOT_MAX_ROWS } from '../../core/budgets/run-safety-budgets-lab.ts'
import type { DbRowObservation } from '../../host-db-snapshot-log.ts'
import { foldedId } from '../../kernel/causal/db-row-diff-parties.ts'
import { carriesToken } from '../../kernel/causal/db-row-ownership.ts'
import { rowKey } from '../../runtime/lab/lab-db-seed-adoption-fk-walk.ts'

export type GrantClosure =
  | { readonly kind: 'complete'; readonly rows: readonly DbRowObservation[] }
  | { readonly kind: 'truncated' }
  | { readonly kind: 'aborted' }

interface Node {
  readonly row: DbRowObservation
  /** Already read by the row's own capture (it may carry the walk on, but is never returned). */
  readonly captured: boolean
  readonly foldedPk: string
  readonly cells: readonly { readonly text: string; readonly folded: string }[]
}

const nodeOf = (row: DbRowObservation, captured: boolean): Node => ({
  row,
  captured,
  foldedPk: foldedId(row.pk),
  cells: row.cells.flatMap(({ value: v }) =>
    v.kind === 'text' ? [{ text: v.spelling, folded: foldedId(v.spelling) }] : [],
  ),
})

/** `from` carries `to`'s key: every `carriesToken` match contains the folded key, so the fold only skips misses. */
const carriesKey = (from: Node, to: Node): boolean =>
  from.cells.some(c => c.folded.includes(to.foldedPk) && carriesToken(c.text, to.row.pk))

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
      if (reached.length > DB_ROW_SNAPSHOT_MAX_ROWS) return { kind: 'truncated' }
    }
    pending = rest
  }
  return { kind: 'complete', rows: reached }
}
