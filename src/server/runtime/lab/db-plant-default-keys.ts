/**
 * Engine-default key attachment probe of the batched lab DB plant (`layer: runtime`, `db-plant-insert.ts` sibling): a
 * fresh row whose omitted integer / uuid column the engine filled with an existing row's primary key would silently
 * attach the canary to that row, so such rows are found (and rolled back by the caller) before any canary is recorded.
 */
import type { DbCellRef, DbValueClass } from './db-plant.ts'
import type { InsertOwnedHost } from './db-plant-insert.ts'
import { type SelectSpec, singlePkOf } from './db-plant-reads.ts'

/** Integer / uuid columns: an engine default of these can silently reference an existing row. */
export function holdsKey(c: DbValueClass): boolean {
  switch (c) {
    case 'signed_int':
    case 'unsigned_int':
    case 'uuid':
      return true
    case 'text':
    case 'temporal':
    case 'json':
    case 'boolean':
    case 'enum':
    case 'other':
      return false
    default:
      return assertNever(c)
  }
}

/**
 * Per inserted row, whether any integer / uuid column the INSERT omitted (other than its own primary key) carries the
 * primary-key value of an existing row of ANY single-key table of the graph (the row itself excepted): an engine
 * `DEFAULT 1` would silently attach the fresh row to a shared parent, declared FK or not. Two batched reads.
 */
export async function defaultAttachedKeys(
  host: Pick<InsertOwnedHost, 'graph' | 'read'>,
  located: readonly {
    readonly p: { readonly named: ReadonlySet<string> }
    readonly cell: DbCellRef
  }[],
  signal: AbortSignal,
): Promise<boolean[]> {
  const { graph } = host
  const probed: { at: number; spec: SelectSpec }[] = []
  for (const [at, { p, cell }] of located.entries()) {
    const pk = singlePkOf(graph, cell.table)!
    const columns = [...graph.tables.get(cell.table)!.columns]
      .filter(([name, c]) => name !== pk && !p.named.has(name) && holdsKey(c.valueClass))
      .map(([name]) => name)
    if (columns.length > 0)
      probed.push({
        at,
        spec: { table: cell.table, keyColumns: [pk], keys: [cell.pk], columns, match: 'exact' },
      })
  }
  const backs = await host.read(
    probed.map(p => p.spec),
    signal,
  )
  const keyed = [...graph.tables.keys()].flatMap(table => {
    const pk = singlePkOf(graph, table)
    return pk === null ? [] : [{ table, pk }]
  })
  const hits: { at: number; spec: SelectSpec }[] = []
  for (const [k, { at }] of probed.entries()) {
    const back = backs[k]!
    if (back.length !== 1) continue
    for (const key of new Set(back[0]!))
      if (key !== null)
        for (const { table, pk } of keyed)
          hits.push({
            at,
            spec: { table, keyColumns: [pk], keys: [key], columns: [pk], match: 'exact' },
          })
  }
  const found = await host.read(
    hits.map(h => h.spec),
    signal,
  )
  const attached = located.map(() => false)
  for (const [k, { at, spec }] of hits.entries()) {
    const own = located[at]!.cell
    if (found[k]!.some(([key]) => !(spec.table === own.table && key === own.pk)))
      attached[at] = true
  }
  return attached
}

function assertNever(value: never): never {
  throw new Error(`Unhandled DbValueClass ${JSON.stringify(value)}`)
}
