/**
 * Track D3: the rows that decide whether anything in the whole lab links the actor to one judged row (`layer: verify`). A capture's own grant
 * frontier is one declared FK hop deep, so a share through a team, or a share table declaring no FK, is only in the lab
 * scan (`scanGrantRows`). The scanned rows join the capture's frontier and the kernel's one typed walk
 * (`evaluateActorLink`, `db-row-actor-link.ts`) judges them all under the scan's link catalog: a flag, a fraction or an
 * FK into another table never links; a declared reference, or a cell no catalog can type, does. The host keeps no
 * matcher of its own. The scan is never signed or sealed, so the lab's size sets no ceiling.
 */
import type { DbRowObservation } from '../../host-db-snapshot-log.ts'
import type { IndexedRow, IndexedSnapshot } from '../../kernel/causal/db-row-ownership.ts'
import type { GrantScan } from '../../runtime/lab/db-row-snapshot.ts'
import { rowKey } from '../../runtime/lab/lab-db-seed-adoption-fk-walk.ts'

const indexedRowOf = (row: DbRowObservation): IndexedRow => ({
  row,
  cells: new Map(row.cells.map(c => [c.column, c])),
})

/** `s0` joined by every row of `scan`, under the scan's link catalog: what `evaluateActorLink` judges (module doc). */
export function labSnapshotOf(
  s0: IndexedSnapshot,
  scan: Extract<GrantScan, { readonly kind: 'complete' }>,
): IndexedSnapshot {
  // A row the capture read itself keeps the capture's reading: only that one carries live owner custody.
  const links = new Map(s0.links)
  for (const row of scan.rows) {
    const key = rowKey(row)
    if (!s0.rows.has(key) && !links.has(key)) links.set(key, indexedRowOf(row))
  }
  const fact = { ...s0.fact, linkCatalog: scan.linkCatalog }
  return { fact, rows: s0.rows, links }
}
