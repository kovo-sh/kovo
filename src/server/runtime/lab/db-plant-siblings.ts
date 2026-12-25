/**
 * Owner-referencing and same-tenant sibling row reads of the batched lab DB plant (`layer: runtime`,
 * `db-plant-insert.ts` sibling): the existing rows of a table under an owner row (a 1:1 table's held row, the sibling a
 * fresh row copies its app-valid cells from), each in batched read rounds.
 */
import type { DbGraphForeignKey, DbInsertRequest, DbRowKey } from './db-plant.ts'
import { DbPlantProtocolError, mapNonEmpty } from './db-engine/stream.ts'
import type { InsertOwnedHost } from './db-plant-insert.ts'
import {
  cellReader,
  keyedSpec,
  scopeVerdict,
  type SelectSpec,
  fksTo,
  singlePkOf,
  walkClosures,
} from './db-plant-reads.ts'

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

const referencedColumns = (fks: readonly DbGraphForeignKey[]): string[] => [
  ...new Set(fks.flatMap(f => f.columns.map(c => c.refColumn))),
]

/**
 * Per want, the primary keys (sorted by text) of the existing rows of its table that reference the owner row through
 * one of `fks` (each an FK to the owner's table, matched by its whole tuple). Two batched read rounds: the owner rows'
 * referenced values, then the referencing rows.
 */
export async function referencingRows(
  host: InsertOwnedHost,
  wants: readonly {
    readonly req: DbInsertRequest
    readonly ownerPk: string
    readonly fks: readonly DbGraphForeignKey[]
  }[],
  signal: AbortSignal,
): Promise<string[][]> {
  const { graph } = host
  const asked = wants.flatMap((w, at) => (w.fks.length > 0 ? [{ ...w, at }] : []))
  const ownerCells = await host.read(
    asked.map(({ req, ownerPk, fks }) =>
      keyedSpec(req.owner.table, [[ownerPk, req.owner.pk]], referencedColumns(fks)),
    ),
    signal,
  )
  const probes: { at: number; spec: SelectSpec }[] = []
  for (const [k, { at, req, fks }] of asked.entries()) {
    const owner = ownerCells[k]!
    if (owner.length !== 1) continue
    const cell = cellReader(referencedColumns(fks), owner[0]!)
    for (const { columns } of fks) {
      // A row holding a NULL component is referenced by nothing.
      if (columns.some(c => cell(c.refColumn) === null)) continue
      const key: DbRowKey = mapNonEmpty(columns, c => [c.column, cell(c.refColumn)!] as const)
      probes.push({ at, spec: keyedSpec(req.table, key, [singlePkOf(graph, req.table)!]) })
    }
  }
  const found = await host.read(
    probes.map(p => p.spec),
    signal,
  )
  const keys = wants.map(() => new Set<string>())
  for (const [k, { at, spec }] of probes.entries())
    for (const [key] of found[k]!) {
      if (key === null || key === undefined)
        throw new DbPlantProtocolError(
          `referencing ${spec.table}: a matched row has a NULL primary key`,
        )
      keys[at]!.add(key)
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
      fks: fksTo(graph.tables.get(w.req.table)!, w.req.owner.table),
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
