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
 *     never promoted (so it never vetoes their role-group anchors), while one other tenant's multi-row holder of a
 *     root row leaves it promoted (that holder spans tenants, `shared`);
 *   - a persona holding >= 2 rows of a proven root table `T` is refused `shared` (its identity spans tenants), unless
 *     those rows nest under its own single root: `T` declares an FK to the PK of a proven root table `R` the persona
 *     holds exactly one promoted row `r` of, every one of its `T` rows names that same `r`, and none of them is held
 *     by a persona of another tenant (a child table under one tenant root is no tenant boundary of its own), or unless
 *     its declared tenant `G` resolves a unique tenant-exclusive root of `T`: >= 2 personas of `G` hold `T` rows, the
 *     rows ALL of them hold are exactly one row `r_G`, and no row any of them holds (`r_G` or a personal one) is held by
 *     a persona outside `G`; each multi-row persona of `G` then anchors `r_G` (a team workspace beside personal ones). A
 *     lone persona (or a tenant-less one) never resolves this way: no intersection witness, it stays `shared`; or
 *     unless its rows split into ONE row no other tenant holds beside shared non-partitioning role rows that personas
 *     of other tenants also hold, nested under no tenant (every declared parent cell NULL, or naming a deployment-wide
 *     row personas of >= 2 tenants reach in a table that is no proven root) and no persona's root (`roleGroupAnchors`):
 *     the exclusive row anchors it;
 *   - the walk costs two batched engine reads (identity cells, hop-1 membership rows) plus one per hop depth.
 */
import type {
  DbForeignKey,
  DbPlant,
  DbRowRef,
  DbRowSelect,
  DbRowSelectOutcome,
  DbSchemaGraph,
  DbTableSchema,
} from './db-plant.ts'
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
export type TenantRootOutcome =
  | { readonly kind: 'roots'; readonly roots: readonly DbRowRef[] }
  | { readonly kind: 'shared'; readonly rootTable: string }

/** One declared hop from an identity table to a candidate root table. */
type RootPath =
  | { readonly kind: 'outbound'; readonly fk: DbForeignKey }
  | {
      readonly kind: 'membership'
      readonly via: string
      readonly from: DbForeignKey
      readonly to: readonly DbForeignKey[]
    }

const singlePk = (t: DbTableSchema | undefined): string | null =>
  t !== undefined && t.primaryKey.length === 1 ? t.primaryKey[0]! : null

/** Every one-hop path from `identityTable` to a single-PK table other than itself (catalog order is sorted). */
function rootPaths(graph: DbSchemaGraph, identityTable: string): RootPath[] {
  const isRoot = (table: string, via: string | null): boolean =>
    table !== identityTable && table !== via && singlePk(graph.tables.get(table)) !== null
  const paths: RootPath[] = []
  for (const fk of graph.tables.get(identityTable)?.foreignKeys ?? [])
    if (isRoot(fk.refTable, null)) paths.push({ kind: 'outbound', fk })
  for (const [via, t] of [...graph.tables].sort(([a], [b]) => a.localeCompare(b))) {
    if (via === identityTable) continue
    const to = t.foreignKeys.filter(f => isRoot(f.refTable, via))
    if (to.length === 0) continue
    for (const from of t.foreignKeys.filter(f => f.refTable === identityTable))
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
 * there with the row's onward FK cells (column -> value), its declared parent provenance.
 */
interface Reach {
  readonly depth: number
  readonly rows: Map<string, ReadonlyMap<string, string | null>>
}

/** One pending parent read: persona `at` following `fk` with `value` to a row at hop `depth`. */
interface ParentHop {
  readonly at: number
  readonly fk: DbForeignKey
  readonly value: string | null
  readonly depth: number
}

/** Every resolved persona's exclusive tenant roots (aligned with `resolved`): one batched read per walk level. */
export async function resolveTenantRoots(
  plant: DbPlant,
  graph: DbSchemaGraph,
  resolved: readonly TenantRootWalkInput[],
  signal: AbortSignal,
): Promise<TenantRootOutcome[]> {
  const reached = resolved.map(() => new Map<string, Reach>())
  /** Records `pk` of `table` at `depth`; true only when it is new at the table's (first) depth. */
  const reach = (
    at: number,
    table: string,
    pk: string | null,
    depth: number,
    cells: ReadonlyMap<string, string | null>,
  ): boolean => {
    if (pk === null) return false
    const known = reached[at]!.get(table)
    if (known === undefined) {
      reached[at]!.set(table, { depth, rows: new Map([[pk, cells]]) })
      return true
    }
    if (known.depth !== depth || known.rows.has(pk)) return false
    known.rows.set(pk, cells)
    return true
  }
  /** Outbound FKs a reached row of `table` continues through: single-PK parents other than the identity table. */
  const onward = (at: number, table: string): DbForeignKey[] =>
    (graph.tables.get(table)?.foreignKeys ?? []).filter(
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
    const req = { table: row.table, keyColumn: pk, key: row.pk, columns: [first, ...rest] } as const
    cells.add(req, rows => {
      // The identity row was resolved by primary key a moment ago: any other count fails the walk closed (no roots).
      if (rows.length !== 1) return
      const cell = (column: string): string | null => rows[0]![req.columns.indexOf(column)] ?? null
      for (const path of paths) {
        if (path.kind === 'outbound') {
          pending.push({ at, fk: path.fk, value: cell(path.fk.column), depth: 1 })
          continue
        }
        const value = cell(path.from.refColumn)
        if (value === null) continue
        const [to0, ...toRest] = path.to
        const columns = [to0!.column, ...toRest.map(f => f.column)] as const
        hops.add({ table: path.via, keyColumn: path.from.column, key: value, columns }, found => {
          for (const hop of found)
            for (const [i, fk] of path.to.entries())
              pending.push({ at, fk, value: hop[i] ?? null, depth: 1 })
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
    for (const { at, fk, value, depth } of level) {
      const pk = singlePk(graph.tables.get(fk.refTable))
      if (value === null || pk === null) continue
      const next = onward(at, fk.refTable)
      const columns = [pk, ...new Set(next.map(f => f.column))] as const
      const req = { table: fk.refTable, keyColumn: fk.refColumn, key: value, columns } as const
      parents.add(req, rows => {
        for (const parent of rows) {
          const cells = new Map(columns.map((c, i) => [c, parent[i] ?? null] as const))
          if (!reach(at, fk.refTable, parent[0] ?? null, depth, cells)) continue
          for (const up of next)
            pending.push({ at, fk: up, value: cells.get(up.column) ?? null, depth: depth + 1 })
        }
      })
    }
    await parents.run(plant, signal)
  }
  return classify(graph, resolved, reached)
}

/** Proven root tables (see the module header), then each persona's anchors or its `shared` refusal. */
function classify(
  graph: DbSchemaGraph,
  resolved: readonly TenantRootWalkInput[],
  reached: readonly ReadonlyMap<string, Reach>[],
): TenantRootOutcome[] {
  const tables = [...new Set(reached.flatMap(m => [...m.keys()]))].sort()
  const roots = resolved.map((): DbRowRef[] => [])
  const proven: string[] = []
  /** `at\0table` pairs whose multi-row holding resolved to its tenant's unique intersected root. */
  const intersected = new Set<string>()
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
    proven.push(table)
    for (const { at, pk, depth } of single) {
      // A row multi-row holders of >= 2 tenant keys also hold is a shared role row, never a single-tenant root.
      if ((multiTenants.get(pk)?.size ?? 0) >= 2) continue
      const witnesses = single.filter(q => q.pk === pk && resolved[q.at]!.persona.tenant !== null)
      if (depth === 1 || (resolved[at]!.persona.tenant !== null && witnesses.length >= 2))
        roots[at]!.push({ table, pk })
    }
    const tenantRootOf = intersectedRoots(resolved, reached, table)
    for (const [at, { persona }] of resolved.entries()) {
      const pk = tenantRootOf.get(tenantKey(persona))
      if (pk === undefined || (reached[at]!.get(table)?.rows.size ?? 0) < 2) continue
      roots[at]!.push({ table, pk })
      intersected.add(`${at}\u0000${table}`)
    }
  }
  for (const [at, root] of roleGroupAnchors(graph, resolved, reached, roots, proven)) {
    roots[at]!.push(root)
    intersected.add(`${at}\u0000${root.table}`)
  }
  /** `at`'s rows of `table` all name its one promoted row of another proven root table; no other tenant holds any. */
  const nested = (at: number, table: string, own: Reach['rows']): boolean => {
    const tenant = tenantKey(resolved[at]!.persona)
    const collides = resolved.some(
      (q, other) =>
        tenantKey(q.persona) !== tenant &&
        [...own.keys()].some(pk => reached[other]!.get(table)?.rows.has(pk) === true),
    )
    if (collides) return false
    return (graph.tables.get(table)?.foreignKeys ?? []).some(fk => {
      const held = roots[at]!.filter(r => r.table === fk.refTable)
      if (fk.refTable === table || held.length !== 1) return false
      if (fk.refColumn !== singlePk(graph.tables.get(fk.refTable))) return false
      return [...own.values()].every(cells => cells.get(fk.column) === held[0]!.pk)
    })
  }
  const spans = (at: number, table: string): boolean => {
    const own = reached[at]!.get(table)?.rows
    if (own === undefined || own.size <= 1 || intersected.has(`${at}\u0000${table}`)) return false
    return !nested(at, table, own)
  }
  return resolved.map((_, at): TenantRootOutcome => {
    const rootTable = proven.find(table => spans(at, table))
    return rootTable === undefined
      ? { kind: 'roots', roots: roots[at]! }
      : { kind: 'shared', rootTable }
  })
}

/**
 * Multi-row holders of proven root tables beside shared non-partitioning role rows (`[persona index, root row]`): a
 * persona of a declared tenant, not yet anchored in a proven table `T`, whose `T` rows split into exactly ONE row no
 * persona of another tenant key holds, and >= 1 role row a persona of another tenant key also holds. A role row must
 * nest under no tenant (every declared parent FK cell NULL, or naming a keyed deployment-wide row: a row of a table
 * that is no proven root, reached by personas of >= 2 tenant keys, so it partitions nothing) and be no persona's root,
 * and the exclusive row must name no root of another tenant's persona (both checked against every root and every
 * candidate anchor, so a candidate only ever narrows another). The exclusive row follows the promotion rule: hop 1, or >= 2
 * personas of the declared tenant hold it. Two exclusive rows, none, or a role row nested under (or itself) a root
 * stay `shared` (fail closed); a role row is never anchored, so nothing is planted under it.
 */
function roleGroupAnchors(
  graph: DbSchemaGraph,
  resolved: readonly TenantRootWalkInput[],
  reached: readonly ReadonlyMap<string, Reach>[],
  roots: readonly (readonly DbRowRef[])[],
  proven: readonly string[],
): [number, DbRowRef][] {
  const candidates: { at: number; root: DbRowRef; role: string[] }[] = []
  for (const table of proven)
    for (const [at, { persona }] of resolved.entries()) {
      const own = reached[at]!.get(table)
      if (persona.tenant === null || own === undefined || own.rows.size < 2) continue
      if (roots[at]!.some(r => r.table === table)) continue
      const tenant = tenantKey(persona)
      const holders = (pk: string): number[] =>
        resolved.flatMap((_, other) =>
          reached[other]!.get(table)?.rows.has(pk) === true ? [other] : [],
        )
      const crossTenant = (pk: string): boolean =>
        holders(pk).some(other => tenantKey(resolved[other]!.persona) !== tenant)
      const pks = [...own.rows.keys()]
      const [exclusive, ...more] = pks.filter(pk => !crossTenant(pk))
      if (exclusive === undefined || more.length > 0) continue
      const witnesses = holders(exclusive).filter(other => resolved[other]!.persona.tenant !== null)
      if (own.depth === 1 || witnesses.length >= 2)
        candidates.push({ at, root: { table, pk: exclusive }, role: pks.filter(crossTenant) })
    }
  const anchored = resolved.map((_, at) => [
    ...roots[at]!,
    ...candidates.flatMap(c => (c.at === at ? [c.root] : [])),
  ])
  const rowKey = (r: DbRowRef): string => JSON.stringify([r.table, r.pk])
  const cellsOf = (at: number, r: DbRowRef) => reached[at]!.get(r.table)?.rows.get(r.pk)
  /** Rows the declared parent FK cells of `at`'s reached row `r` name (`keyed`: the FK targets the parent's PK). */
  const parentsOf = (at: number, r: DbRowRef): (DbRowRef & { readonly keyed: boolean })[] =>
    (graph.tables.get(r.table)?.foreignKeys ?? []).flatMap(fk => {
      const value = cellsOf(at, r)?.get(fk.column)
      if (value === null || value === undefined) return []
      const keyed = fk.refColumn === singlePk(graph.tables.get(fk.refTable))
      return [{ table: fk.refTable, pk: value, keyed }]
    })
  const provenTables = new Set(proven)
  /** A keyed parent of a non-root table that personas of >= 2 tenant keys reach: it nests a role row under no tenant. */
  const deploymentWide = (p: DbRowRef & { readonly keyed: boolean }): boolean =>
    p.keyed &&
    !provenTables.has(p.table) &&
    new Set(
      resolved.flatMap(({ persona }, other) =>
        reached[other]!.get(p.table)?.rows.has(p.pk) === true ? [tenantKey(persona)] : [],
      ),
    ).size >= 2
  return candidates.flatMap(({ at, root, role }): [number, DbRowRef][] => {
    const tenant = tenantKey(resolved[at]!.persona)
    const anyRoot = new Set(anchored.flat().map(rowKey))
    const foreignRoot = new Set(
      anchored.flatMap((rs, other) =>
        tenantKey(resolved[other]!.persona) === tenant ? [] : rs.map(rowKey),
      ),
    )
    const roleRows = role.map(pk => ({ table: root.table, pk }))
    if (roleRows.some(r => anyRoot.has(rowKey(r)) || !parentsOf(at, r).every(deploymentWide)))
      return []
    if (parentsOf(at, root).some(p => !p.keyed || foreignRoot.has(rowKey(p)))) return []
    return [[at, root]]
  })
}

/**
 * Each declared tenant's unique tenant-exclusive root row of `table` (tenant key -> primary key): >= 2 of its personas
 * hold rows of `table`, exactly one row is held by ALL of them, and no row any of them holds is held by a persona of
 * another tenant key (a tenant-less persona is its own key, so it never witnesses nor joins an intersection).
 */
function intersectedRoots(
  resolved: readonly TenantRootWalkInput[],
  reached: readonly ReadonlyMap<string, Reach>[],
  table: string,
): Map<string, string> {
  const holdings = new Map<string, ReadonlySet<string>[]>()
  for (const [at, { persona }] of resolved.entries()) {
    const rows = reached[at]!.get(table)?.rows
    if (rows === undefined || rows.size === 0) continue
    const key = tenantKey(persona)
    holdings.set(key, [...(holdings.get(key) ?? []), new Set(rows.keys())])
  }
  const out = new Map<string, string>()
  for (const [tenant, sets] of holdings) {
    if (sets.length < 2) continue
    const [first, ...rest] = sets
    const shared = [...first!].filter(pk => rest.every(s => s.has(pk)))
    if (shared.length !== 1) continue
    const held = new Set(sets.flatMap(s => [...s]))
    const collides = [...holdings].some(
      ([other, theirs]) => other !== tenant && theirs.some(s => [...s].some(pk => held.has(pk))),
    )
    if (!collides) out.set(tenant, shared[0]!)
  }
  return out
}
