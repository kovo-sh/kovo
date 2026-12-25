/**
 * Owner-referencing and same-tenant sibling row reads of the batched lab DB plant (`layer: runtime`,
 * `db-plant-insert.ts` sibling): the existing rows of a table under an owner row (a 1:1 table's held row, the sibling a
 * fresh row copies its app-valid cells from), each in batched read rounds.
 */
import type { DbInsertRequest } from './db-plant.ts'
import { DbPlantProtocolError } from './db-engine/stream.ts'
import type { InsertOwnedHost } from './db-plant-insert.ts'
import {
  cellReader,
  companionsHeld,
  type DbRowFk,
  rowFksOf,
  scopeVerdict,
  type SelectSpec,
  singlePkOf,
  walkClosures,
} from './db-plant-reads.ts'

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/**
 * Per want, the primary keys (sorted by text) of the existing rows of its table that reference the owner row through
 * one of `fks` (each an FK to the owner's table; a composite one with a NULL component references nothing). Two batched read rounds: the owner rows' referenced values, then the
 * referencing rows.
 */
export async function referencingRows(
  host: InsertOwnedHost,
  wants: readonly {
    readonly req: DbInsertRequest
    readonly ownerPk: string
    readonly fks: readonly DbRowFk[]
  }[],
  signal: AbortSignal,
): Promise<string[][]> {
  const { graph } = host
  const asked = wants.flatMap((w, at) => (w.fks.length > 0 ? [{ ...w, at }] : []))
  const ownerCells = await host.read(
    asked.map(({ req, ownerPk, fks }) => ({
      table: req.owner.table,
      keyColumns: [ownerPk],
      keys: [req.owner.pk],
      columns: fks.map(f => f.refColumn),
      match: 'exact',
    })),
    signal,
  )
  const probes: { at: number; fk: DbRowFk; spec: SelectSpec }[] = []
  for (const [k, { at, req, fks }] of asked.entries()) {
    const owner = ownerCells[k]!
    if (owner.length !== 1) continue
    for (const [j, fk] of fks.entries()) {
      const columns = [singlePkOf(graph, req.table)!, ...fk.companions.map(c => c.column)]
      const key = owner[0]![j]
      if (key === null || key === undefined) continue
      probes.push({
        at,
        fk,
        spec: { table: req.table, keyColumns: [fk.column], keys: [key], columns, match: 'exact' },
      })
    }
  }
  const found = await host.read(
    probes.map(p => p.spec),
    signal,
  )
  const keys = wants.map(() => new Set<string>())
  for (const [k, { at, fk, spec }] of probes.entries())
    for (const row of found[k]!) {
      const [key] = row
      if (key === null || key === undefined)
        throw new DbPlantProtocolError(
          `referencing ${spec.table}: a matched row has a NULL primary key`,
        )
      if (companionsHeld(fk, cellReader(spec.columns, row))) keys[at]!.add(key)
    }
  return keys.map(c => [...c].sort(byText))
}

/**
 * Per want, the first (by primary-key text) existing row of its table that references the owner row through an owner
 * FK and, for a cross-tenant scope, whose own walked closure sits under exactly the scope's tenant root; null when
 * none does. Three batched read rounds: the owner rows' referenced values, the candidate rows, their closures.
 */
export async function siblingRows(
  host: InsertOwnedHost,
  wants: readonly { readonly req: DbInsertRequest; readonly ownerPk: string }[],
  roots: ReadonlySet<string>,
  signal: AbortSignal,
): Promise<(string | null)[]> {
  const { graph } = host
  const ordered = await referencingRows(
    host,
    wants.map(w => ({
      ...w,
      fks: rowFksOf(graph, graph.tables.get(w.req.table)!).filter(
        f => f.refTable === w.req.owner.table,
      ),
    })),
    signal,
  )
  const starts = wants.flatMap(({ req }, at) =>
    req.scope.kind === 'cross_tenant' ? ordered[at]!.map(pk => ({ table: req.table, pk })) : [],
  )
  const closures = await walkClosures(graph, starts, host.read, signal)
  return wants.map(({ req }, at) => {
    const ok = (pk: string) =>
      scopeVerdict(graph, req.scope, roots, closures, { table: req.table, pk }) === null
    return ordered[at]!.find(ok) ?? null
  })
}
