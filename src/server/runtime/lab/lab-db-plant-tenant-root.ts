/**
 * Exclusive tenant roots of the lab-startup DB plant (`layer: runtime`, `lab-db-plant-identity.ts` sibling): the
 * single-tenant ancestor rows a persona's identity row belongs to, proven from the declared FK graph and the personas'
 * own declared tenants only (never a table or column name):
 *   - a candidate root table `T` is any single-PK table reached from the identity table by declared hops: hop 1 is an
 *     outbound FK of the identity row, or a table `J` holding an FK to the identity table and one to `T` (membership);
 *     hop n+1 is an outbound FK of a row reached at hop n (breadth-first: a persona reaches each table at ONE depth, the
 *     first, so a self-referencing or cyclic FK graph never re-enters a table and the walk ends with the rows);
 *   - `T` is a proven tenant-root table only when the personas holding exactly one `T` row span >= 2 declared tenants,
 *     every same-tenant pair holds the same row and every cross-tenant pair a disjoint one (a lookup row two tenants
 *     share, or a split tenant, disproves the whole table: nothing is ever planted under it);
 *   - a hop-1 root row is promoted for each of its holders; a multi-hop root row only for a persona with a same-tenant
 *     agreement witness: >= 2 personas of its declared tenant holding that same row (a tenant's lone persona, or a
 *     tenant-less one, stays at hop 1); a row multi-row holders of >= 2 tenant keys also hold is a shared role row,
 *     never promoted, while one other tenant's multi-row holder of a root row leaves it promoted (that holder spans tenants, `shared`);
 *   - a persona holding >= 2 rows of a proven root table is refused `shared` (its identity spans tenants);
 *   - each account's organisations are read off the same walk's direct links (`lab-db-account-organisations.ts`);
 *   - the walk costs two batched engine reads (identity cells, hop-1 membership rows) plus one per hop depth.
 */
import type {
  DbPlant,
  DbRowRef,
  DbRowSelect,
  DbRowSelectOutcome,
  DbSchemaGraph,
  DbTableSchema,
} from './db-plant.ts'
import { type DbSingleForeignKey, singleFksOf } from './db-plant-reads.ts'
import {
  type DirectLink,
  type OrganisationReading,
  organisationsOf,
  type RowOrganisations,
  withHomeRows,
} from './lab-db-account-organisations.ts'
import type { LabPlantPersona } from './lab-db-plant-startup.ts'

/** One persona whose identity row resolved. */
export interface TenantRootWalkInput {
  readonly persona: LabPlantPersona
  readonly row: DbRowRef
}

/**
 * A persona's proven exclusive tenant-root rows (possibly none), or its identity spanning several rows of the proven
 * root table `rootTable` (the first such table in catalog order).
 */
export type TenantRootOutcome = { readonly organisations: OrganisationReading } & (
  | { readonly kind: 'roots'; readonly roots: readonly DbRowRef[] }
  | { readonly kind: 'shared'; readonly rootTable: string }
)

/** One declared hop from an identity table to a candidate root table. */
type RootPath =
  | { readonly kind: 'outbound'; readonly fk: DbSingleForeignKey }
  | {
      readonly kind: 'membership'
      readonly via: string
      readonly from: DbSingleForeignKey
      readonly to: readonly DbSingleForeignKey[]
    }

const singlePk = (t: DbTableSchema | undefined): string | null =>
  t !== undefined && t.primaryKey.length === 1 ? t.primaryKey[0]! : null

/** Every one-hop path from `identityTable` to a single-PK table other than itself (catalog order is sorted). */
function rootPaths(graph: DbSchemaGraph, identityTable: string): RootPath[] {
  const isRoot = (table: string, via: string | null): boolean =>
    table !== identityTable && table !== via && singlePk(graph.tables.get(table)) !== null
  const paths: RootPath[] = []
  for (const fk of singleFksOf(graph.tables.get(identityTable)))
    if (isRoot(fk.refTable, null)) paths.push({ kind: 'outbound', fk })
  for (const [via, t] of [...graph.tables].sort(([a], [b]) => a.localeCompare(b))) {
    if (via === identityTable) continue
    const fks = singleFksOf(t)
    const to = fks.filter(f => isRoot(f.refTable, via))
    if (to.length === 0) continue
    for (const from of fks.filter(f => f.refTable === identityTable))
      paths.push({ kind: 'membership', via, from, to })
  }
  return paths
}

/** Collects selects with their consumers and runs them as ONE batched `selectRows` call. */
class SelectBatch {
  private readonly reqs: DbRowSelect[] = []
  private readonly sinks: ((rows: readonly (readonly (string | null)[])[]) => void)[] = []

  add(req: DbRowSelect, sink: (rows: readonly (readonly (string | null)[])[]) => void): void {
    this.reqs.push(req)
    this.sinks.push(sink)
  }

  async run(plant: DbPlant, signal: AbortSignal): Promise<void> {
    if (this.reqs.length === 0) return
    const outcomes = await plant.selectRows(this.reqs, signal)
    for (const [at, req] of this.reqs.entries()) this.sinks[at]!(rowsOf(outcomes[at], req))
  }
}

/** Selected rows of a catalog-derived request; a refusal or a missing outcome is a host breach. */
function rowsOf(
  outcome: DbRowSelectOutcome | undefined,
  req: DbRowSelect,
): readonly (readonly (string | null)[])[] {
  if (outcome === undefined) throw new Error(`lab db plant: ${req.table} root walk has no outcome`)
  if (outcome.kind === 'refused')
    throw new Error(`lab db plant: ${req.table} root walk refused (${outcome.reason})`)
  return outcome.rows
}

/** The tenant equivalence key: a declared tenant, or the persona alone when it declares none. */
const tenantKey = (p: LabPlantPersona): string =>
  p.tenant === null ? JSON.stringify(['persona', p.handle]) : JSON.stringify(['tenant', p.tenant])

/**
 * A persona's reach into one candidate root table: the hop depth it first reached it at, and each primary key reached
 * there.
 */
interface Reach {
  readonly depth: number
  readonly rows: Set<string>
}

/** One pending parent read: persona `at` following `fk` with `value` to a row at hop `depth`. */
interface ParentHop {
  readonly at: number
  readonly fk: DbSingleForeignKey
  readonly value: string | null
  readonly depth: number
  /** The declared hop from the identity row itself; `null` beyond the first hop. */
  readonly link: Pick<DirectLink, 'kind' | 'path'> | null
}

/** Every resolved persona's exclusive tenant roots (aligned with `resolved`): one batched read per walk level. */
export async function resolveTenantRoots(
  plant: DbPlant,
  graph: DbSchemaGraph,
  resolved: readonly TenantRootWalkInput[],
  signal: AbortSignal,
): Promise<TenantRootOutcome[]> {
  const reached = resolved.map(() => new Map<string, Reach>())
  const links = resolved.map((): DirectLink[] => [])
  /** Records `pk` of `table` at `depth`; true only when it is new at the table's (first) depth. */
  const reach = (at: number, table: string, pk: string | null, depth: number): boolean => {
    if (pk === null) return false
    const known = reached[at]!.get(table)
    if (known === undefined) {
      reached[at]!.set(table, { depth, rows: new Set([pk]) })
      return true
    }
    if (known.depth !== depth || known.rows.has(pk)) return false
    known.rows.add(pk)
    return true
  }
  /** Outbound FKs a reached row of `table` continues through: single-PK parents other than the identity table. */
  const onward = (at: number, table: string): DbSingleForeignKey[] =>
    singleFksOf(graph.tables.get(table)).filter(
      f =>
        f.refTable !== resolved[at]!.row.table && singlePk(graph.tables.get(f.refTable)) !== null,
    )
  let pending: ParentHop[] = []
  const pathsOf = new Map<string, RootPath[]>()
  const hops = new SelectBatch()
  const cells = new SelectBatch()
  for (const [at, { row }] of resolved.entries()) {
    const pk = singlePk(graph.tables.get(row.table))
    const paths = pathsOf.get(row.table) ?? rootPaths(graph, row.table)
    pathsOf.set(row.table, paths)
    const [first, ...rest] = [
      ...new Set(paths.map(p => (p.kind === 'outbound' ? p.fk.column : p.from.refColumn))),
    ]
    if (pk === null || first === undefined) continue
    const req = { table: row.table, key: [[pk, row.pk]], columns: [first, ...rest] } as const
    cells.add(req, rows => {
      // The identity row was resolved by primary key a moment ago: any other count fails the walk closed (no roots).
      if (rows.length !== 1) return
      const cell = (column: string): string | null => rows[0]![req.columns.indexOf(column)] ?? null
      for (const path of paths) {
        if (path.kind === 'outbound') {
          const link = { kind: 'outbound', path: JSON.stringify([path.fk.column]) } as const
          pending.push({ at, fk: path.fk, value: cell(path.fk.column), depth: 1, link })
          continue
        }
        const value = cell(path.from.refColumn)
        if (value === null) continue
        const [to0, ...toRest] = path.to
        const columns = [to0!.column, ...toRest.map(f => f.column)] as const
        hops.add({ table: path.via, key: [[path.from.column, value]], columns }, found => {
          for (const hop of found)
            for (const [i, fk] of path.to.entries()) {
              const hopPath = JSON.stringify([path.via, path.from.column, fk.column])
              const link = { kind: 'membership', path: hopPath } as const
              pending.push({ at, fk, value: hop[i] ?? null, depth: 1, link })
            }
        })
      }
    })
  }
  await cells.run(plant, signal)
  await hops.run(plant, signal)
  while (pending.length > 0) {
    const level = pending
    pending = []
    const parents = new SelectBatch()
    for (const { at, fk, value, depth, link } of level) {
      const pk = singlePk(graph.tables.get(fk.refTable))
      if (value === null || pk === null) continue
      const next = onward(at, fk.refTable)
      const columns = [pk, ...new Set(next.map(f => f.column))] as const
      const req = { table: fk.refTable, key: [[fk.refColumn, value]], columns } as const
      parents.add(req, rows => {
        for (const parent of rows) {
          const cells = new Map(columns.map((c, i) => [c, parent[i] ?? null] as const))
          if (link !== null && parent[0] != null)
            links[at]!.push({ ...link, table: fk.refTable, pk: parent[0] })
          if (!reach(at, fk.refTable, parent[0] ?? null, depth)) continue
          for (const up of next)
            pending.push({
              ...{ at, fk: up, value: cells.get(up.column) ?? null },
              ...{ depth: depth + 1, link: null },
            })
        }
      })
    }
    await parents.run(plant, signal)
  }
  return classify(resolved, reached, links)
}

/** Proven root tables (see the module header), then each persona's anchors or its `shared` refusal. */
function classify(
  resolved: readonly TenantRootWalkInput[],
  reached: readonly ReadonlyMap<string, Reach>[],
  links: readonly (readonly DirectLink[])[],
): TenantRootOutcome[] {
  const tables = [...new Set(reached.flatMap(m => [...m.keys()]))].sort()
  const roots = resolved.map((): DbRowRef[] => [])
  const proven = new Map<string, RowOrganisations>()
  for (const table of tables) {
    const single: { at: number; tenant: string; pk: string; depth: number }[] = []
    /** The tenant keys of the multi-row holders of each row of `table`. */
    const multiTenants = new Map<string, Set<string>>()
    for (const [at, { persona }] of resolved.entries()) {
      const r = reached[at]!.get(table)
      const [pk, ...more] = r?.rows.keys() ?? []
      if (r !== undefined && pk !== undefined && more.length === 0)
        single.push({ at, tenant: tenantKey(persona), pk, depth: r.depth })
      if (more.length > 0)
        for (const held of r?.rows.keys() ?? [])
          multiTenants.set(held, (multiTenants.get(held) ?? new Set()).add(tenantKey(persona)))
    }
    if (new Set(single.map(s => s.tenant)).size < 2) continue
    const exclusive = single.every(p =>
      single.every(q => (p.tenant === q.tenant) === (p.pk === q.pk)),
    )
    if (!exclusive) continue
    const sharedRow = (pk: string): boolean => (multiTenants.get(pk)?.size ?? 0) >= 2
    const alone = single.map(
      s => [s.pk, sharedRow(s.pk) ? null : resolved[s.at]!.persona.tenant] as const,
    )
    const accounts = resolved.map(({ persona }, at) => ({
      own: persona.tenant,
      held: [...(reached[at]!.get(table)?.rows.keys() ?? [])],
    }))
    proven.set(table, withHomeRows(new Map(alone), accounts))
    for (const { at, pk, depth } of single) {
      // A row multi-row holders of >= 2 tenant keys also hold is a shared role row, never a single-tenant root.
      if (sharedRow(pk)) continue
      const witnesses = single.filter(q => q.pk === pk && resolved[q.at]!.persona.tenant !== null)
      if (depth === 1 || (resolved[at]!.persona.tenant !== null && witnesses.length >= 2))
        roots[at]!.push({ table, pk })
    }
  }
  return resolved.map(({ persona }, at): TenantRootOutcome => {
    const organisations = organisationsOf(persona.tenant, links[at]!, proven)
    const rootTable = [...proven.keys()].find(t => (reached[at]!.get(t)?.rows.size ?? 0) > 1)
    return rootTable === undefined
      ? { kind: 'roots', roots: roots[at]!, organisations }
      : { kind: 'shared', rootTable, organisations }
  })
}
