/**
 * Multi-column-key rows of lab DB seed adoption (`layer: runtime`, `lab-db-seed-adoption.ts` sibling): locates a
 * marker in tables WITHOUT a single-column primary key (a composite primary key such as a join / link table, or no
 * declared primary key at all), which the primary-key lookup (`DbPlant.lookupKeys`) never reads.
 *
 * A custody handle names one row by ONE column (`pkCol` / `pk`), so such a row is adoptable only through a
 * single-column candidate key the catalog declares: its first (by name) single-column non-partial UNIQUE key, read
 * non-NULL on the row itself (`custodyKeyOf`). A located row with no such key (`unkeyed`) is never adopted, yet it is
 * still a row holding the marker: it refuses `row_unkeyed` alone, and makes any other located row `row_ambiguous`
 * (rule 2: exactly one row may hold the marker), never silently ignored as absent.
 *
 * Lookup is exact only (binary whole-cell match through the dialect's text cast, `DbPlant.selectRows` keyed by each
 * marker column): the containment fallback reads single-primary-key tables alone.
 */
import type { DbPlant, DbRowRef, DbRowSelect, DbSchemaGraph } from './db-plant.ts'
import { singlePkOf } from './db-plant-reads.ts'
import { rowKey } from './lab-db-seed-adoption-fk-walk.ts'

/** The column a custody handle names a row of `table` by: its single-column primary key, else a single UNIQUE key. */
export function custodyKeyOf(graph: DbSchemaGraph, table: string): string | null {
  const pk = singlePkOf(graph, table)
  if (pk !== null) return pk
  const t = graph.tables.get(table)
  if (t === undefined) return null
  const [first] = t.uniqueKeys.flatMap(k => (k.length === 1 ? [k[0]!] : [])).sort()
  return first ?? null
}

/**
 * Text and JSON columns of `table` a marker may sit in: never a primary-key column nor the custody key itself. Every
 * lookup and select reads a cell through the dialect's text cast (`DbPlant` `asText` / `equals` / `contains`), so a
 * JSON cell is matched by its engine-serialized text form: a marker stored as a JSON string value never equals that
 * whole form (it is quoted), so it is located only by the containment fallback and must stand there as one whole token.
 */
export function markerColumns(graph: DbSchemaGraph, table: string): string[] {
  const t = graph.tables.get(table)
  if (t === undefined) return []
  const keys = new Set([...t.primaryKey, custodyKeyOf(graph, table)])
  return [...t.columns]
    .filter(([n, c]) => !keys.has(n) && (c.valueClass === 'text' || c.valueClass === 'json'))
    .map(([n]) => n)
}

/** One row of a multi-column-key table holding a marker whole: named by its custody key, or by none (`unkeyed`). */
export type MultiColumnKeyHit =
  | { readonly kind: 'keyed'; readonly ref: DbRowRef; readonly keyCol: string }
  | { readonly kind: 'unkeyed'; readonly table: string }

/**
 * Every value's rows holding it whole across the multi-column-key `tables` (one batched `selectRows` read): keyed
 * rows deduplicated by their custody key, every unkeyed match of one table folded into one `unkeyed` hit (an unkeyed
 * row is refused whatever their count).
 */
export async function lookupMultiColumnKeyRows(
  plant: DbPlant,
  graph: DbSchemaGraph,
  tables: readonly string[],
  values: readonly string[],
  signal: AbortSignal,
): Promise<MultiColumnKeyHit[][]> {
  const specs = values.flatMap((key, i) =>
    tables.flatMap(table => {
      const keyCol = custodyKeyOf(graph, table)
      return markerColumns(graph, table).map(col => {
        const req: DbRowSelect = { table, keyColumn: col, key, columns: [keyCol ?? col] }
        return { i, keyCol, req }
      })
    }),
  )
  const found =
    specs.length === 0
      ? []
      : await plant.selectRows(
          specs.map(s => s.req),
          signal,
        )
  const hits = values.map(() => new Map<string, MultiColumnKeyHit>())
  for (const [at, { i, keyCol, req }] of specs.entries()) {
    const out = found[at]
    if (out === undefined || out.kind === 'refused')
      throw new Error(`seed adoption: ${req.table} lookup refused`)
    for (const [key] of out.rows) {
      const hit: MultiColumnKeyHit =
        keyCol === null || key === null || key === undefined
          ? { kind: 'unkeyed', table: req.table }
          : { kind: 'keyed', ref: { table: req.table, pk: key }, keyCol }
      hits[i]!.set(hit.kind === 'keyed' ? rowKey(hit.ref) : `unkeyed:${hit.table}`, hit)
    }
  }
  return hits.map(m => [...m.values()])
}
