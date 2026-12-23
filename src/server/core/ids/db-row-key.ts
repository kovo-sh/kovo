/**
 * AUDIT20 PR3: the one canonical row key of a composite primary key (`layer: core`; pure, sync, zero-I/O, zero table /
 * column vocabulary), shared by the host's DB row reader (`runtime/lab`) and the confirmation kernel's DB row diff.
 * A composite key spells `[[column, spelling], ...]` (JSON) in the catalog's declared key order, so two reads of one
 * row always spell one key and no component can be confused with another. A single-column key keeps its own spelling.
 */
import { creditReading, parseWireJsonText } from '../json/wire-json.ts'

/** One composite primary-key component: its catalog column and the cell's spelling. */
export type DbRowKeyComponent = readonly [column: string, spelling: string]

/** The canonical row key of a composite primary key (`components` in the catalog's declared key order). */
export function compositeRowPk(components: readonly DbRowKeyComponent[]): string {
  return JSON.stringify(components.map(([column, spelling]) => [column, spelling]))
}

/**
 * The components of a canonical `compositeRowPk` key (two or more `[column, spelling]` pairs, decoded losslessly and
 * re-encoded byte-for-byte), or `null` for any other spelling (a single-column key, or a non-canonical one).
 */
export function compositePkComponents(pk: string): readonly DbRowKeyComponent[] | null {
  if (!pk.startsWith('[[')) return null
  const reading = creditReading(parseWireJsonText(pk))
  if (reading === null || !Array.isArray(reading.value) || reading.value.length < 2) return null
  const pairs: DbRowKeyComponent[] = []
  for (const pair of reading.value as unknown[]) {
    if (!Array.isArray(pair) || pair.length !== 2) return null
    const [column, spelling] = pair as unknown[]
    if (typeof column !== 'string' || typeof spelling !== 'string') return null
    pairs.push([column, spelling])
  }
  return compositeRowPk(pairs) === pk ? pairs : null
}
