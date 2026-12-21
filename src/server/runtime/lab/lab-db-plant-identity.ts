/**
 * Persona identity rows of the lab-startup DB plant (`layer: runtime`, `lab-db-plant-startup.ts` sibling), resolved
 * for every persona at once so a large schema costs a few batched engine reads instead of one per (value, table):
 *   - a persona's identity row is the ONE row of an FK-referenced table whose text cell (or primary key) exactly equals
 *     one of its own attested values; an ambiguous value is discarded, disagreeing values refuse the persona; when
 *     every matching value is ambiguous, the ONE row all of them name (disjoint principal tables per persona class: the
 *     same login value in an admin and a customer table, told apart by the persona's other attested value) resolves it,
 *     any other intersection refuses it;
 *   - disagreeing values whose rows sit in >= 2 tables settle as ONE identity with facets when every other row
 *     references one row through a declared FK column that is alone its table's UNIQUE key or primary key (a 1:1
 *     companion row, read from its own cell), and no other persona's value names any of them; the referenced row is
 *     the identity row, the others its `facets`;
 *   - a value naming one row in each of >= 2 tables (never >= 2 rows of one table), none of which any other
 *     persona's value names, settles to the declared FK parent every other named row reaches through 1:1 FK edges
 *     (a NOT NULL single-column UNIQUE or sole-primary-key FK column, so a parent holds at most one such child) among
 *     those rows' own cells, the other named rows becoming its `facets`; a non-UNIQUE (shared, multi-row) FK is never
 *     a dominance edge. Else it settles to the one named row matched on its table's single-column primary key /
 *     UNIQUE text column (`disambiguate`, no facets); any other shape stays ambiguous;
 *   - a persona's wire-accepted credential principal (`CredentialPrincipal`: RFC 7617 `Basic` user-id / RFC 7519 JWT
 *     `sub`) is matched exactly, and ONLY on a principal table's single-column text / uuid primary key or a
 *     single-column UNIQUE text column (never other text cells, integer keys, or containment); its one
 *     row decides the persona unless an exact value named a different row (`identity_ambiguous`), rows of >= 2 tables
 *     settle only by declared FK-parent dominance, and a row it names that a persona of another (or no) tenant also
 *     resolves to refuses every such holder `identity_shared`;
 *   - a persona's operator-chosen handle never names a row (no handle-text form is ever matched);
 *   - only when neither stage decided a persona (an ORM-associated schema whose identity table no declared FK
 *     references), its attested values (never its operator-chosen handle) may name the ONE row of any other
 *     single-primary-key table under the same exact-value rules; a row two such personas both name refuses each
 *     `identity_ambiguous`. No key-shape or column-name soft FK is ever inferred.
 * Every resolved identity row (whichever stage decided it) also gains its genuine 1:1 companions as facets: the one row of
 * each table whose NOT NULL UNIQUE (or sole-primary-key) declared FK column holds the identity row's key
 * (`withOneToOneFacets`); a shared (non-UNIQUE) FK child is never a facet.
 * Every resolved identity row then gets its proven exclusive tenant-root rows (`lab-db-plant-tenant-root.ts`); an
 * identity row holding several rows of a proven tenant-root table refuses the persona as `identity_shared`
 * (`multi_tenant_root_shared`, naming that root table), unless one of them is its tenant's exclusive row and the
 * others free-standing role rows personas of other tenants share (ignored, never planted under). A catalog
 * declaring no FK at all refuses every persona `no_declared_fk_graph` before any read.
 */
import type {
  DbForeignKey,
  DbKeyLookup,
  DbKeyLookupOutcome,
  DbPlant,
  DbRowRef,
  DbRowSelect,
  DbRowSelectOutcome,
  DbSchemaGraph,
  DbTableSchema,
} from './db-plant.ts'
import { singlePkOf } from './db-plant-reads.ts'
import type {
  LabPlantIdentityRefusal,
  LabPlantIdentityRefusalReason,
  LabPlantPersona,
} from './lab-db-plant-startup.ts'
import { resolveTenantRoots } from './lab-db-plant-tenant-root.ts'

export type IdentityOutcome =
  | {
      readonly kind: 'row'
      readonly row: DbRowRef
      /** The identity row's 1:1 UNIQUE-FK companion rows (its persona's values named them, or their FK cell holds its key). */
      readonly facets: readonly DbRowRef[]
      /** The identity row's proven exclusive tenant-root rows (empty: none proven). */
      readonly tenantRoots: readonly DbRowRef[]
    }
  | IdentityRefusal

/**
 * Why an `identity_shared` identity row is no one persona's (typed sub-reason; never a key or cell value):
 *   - `credential_row_shared`: the row a credential principal names is also resolved by a persona of another (or no)
 *     tenant (`table`: that row's table);
 *   - `multi_tenant_root_shared`: the identity row holds >= 2 rows of the proven tenant-root table `rootTable`;
 *   - `cross_tenant_holder_shared`: personas of >= 2 tenants (or a tenant-less one) resolve the same identity row
 *     (`table`: that row's table; `lab-db-plant-targets.ts`).
 */
export type IdentitySharedCause =
  | { readonly kind: 'credential_row_shared'; readonly table: string }
  | { readonly kind: 'multi_tenant_root_shared'; readonly rootTable: string }
  | { readonly kind: 'cross_tenant_holder_shared'; readonly table: string }

/** A persona's identity refusal: an `identity_shared` one always names its typed cause (`shared`). */
export type IdentityRefusal =
  | {
      readonly kind: 'refused'
      readonly reason: Exclude<LabPlantIdentityRefusalReason, 'identity_shared'>
    }
  | {
      readonly kind: 'refused'
      readonly reason: 'identity_shared'
      readonly shared: IdentitySharedCause
    }

/** A persona's report refusal entry, keeping an `identity_shared` refusal's typed cause. */
export const identityRefusalOf = (persona: string, r: IdentityRefusal): LabPlantIdentityRefusal =>
  r.reason === 'identity_shared'
    ? { persona, reason: r.reason, shared: r.shared }
    : { persona, reason: r.reason }

/**
 * The ONE node every other node reaches through `parentsOf` edges (declared FK-parent dominance among a row set read
 * from the rows' own cells), else null: no node dominates, several do (a cycle), or a node reaches none.
 */
export function fkDominantRoot<T>(
  nodes: readonly T[],
  parentsOf: (node: T) => readonly T[],
): T | null {
  const reach = new Map(
    nodes.map(node => {
      const seen = new Set<T>()
      for (const queue = [...parentsOf(node)]; queue.length > 0;) {
        const next = queue.shift()!
        if (!seen.has(next)) {
          seen.add(next)
          queue.push(...parentsOf(next))
        }
      }
      return [node, seen] as const
    }),
  )
  const roots = nodes.filter(root => nodes.every(n => n === root || reach.get(n)!.has(root)))
  return roots.length === 1 ? roots[0]! : null
}

/** Deterministic key order (digit runs compare numerically). */
const compareKeys = (a: string, b: string): number => a.localeCompare(b, 'en', { numeric: true })

const rowId = (row: DbRowRef): string => JSON.stringify([row.table, row.pk])

/** A persona's distinct non-empty exact identity values (never its credential principal). */
const valuesOf = (p: LabPlantPersona): string[] => [
  ...new Set(
    p.identities.flatMap(v => (typeof v === 'string' ? [v.trim()] : [])).filter(v => v.length > 0),
  ),
]

/** A persona's distinct wire-accepted credential principal values. */
const principalValuesOf = (p: LabPlantPersona): string[] => [
  ...new Set(p.identities.flatMap(v => (typeof v === 'string' ? [] : [v.value]))),
]

/** A table's catalog-key columns: its single-column text / uuid primary key and single-column UNIQUE text columns. */
function catalogKeyColumns(graph: DbSchemaGraph, table: string): string[] {
  const t = graph.tables.get(table)
  const pk = singlePkOf(graph, table)
  if (t === undefined || pk === null) return []
  const pkClass = t.columns.get(pk)?.valueClass
  const unique = t.uniqueKeys.flatMap(k =>
    k.length === 1 && k[0] !== pk && t.columns.get(k[0]!)?.valueClass === 'text' ? [k[0]!] : [],
  )
  return [...(pkClass === 'text' || pkClass === 'uuid' ? [pk] : []), ...unique]
}

/** A persona's identity row (and its 1:1 facets) before its tenant-root walk. */
type IdentityRow = {
  readonly kind: 'row'
  readonly row: DbRowRef
  readonly facets: readonly DbRowRef[]
}
type StagedOutcome = IdentityRow | IdentityRefusal

/**
 * Declared single-column FKs of `t` to `to`'s single primary key whose column is alone `t`'s primary key, or is NOT NULL
 * and alone a UNIQUE key of `t`: a 1:1 companion edge (catalog metadata only). A non-UNIQUE FK column is a shared,
 * multi-row edge (many children, one parent) and never qualifies.
 */
function oneToOneFks(graph: DbSchemaGraph, t: DbTableSchema, to: string): DbForeignKey[] {
  return t.foreignKeys.filter(
    fk =>
      fk.refTable === to &&
      singlePkOf(graph, to) === fk.refColumn &&
      ((t.primaryKey.length === 1 && t.primaryKey[0] === fk.column) ||
        (t.columns.get(fk.column)?.fill === 'required' &&
          t.uniqueKeys.some(k => k.length === 1 && k[0] === fk.column))),
  )
}

/** Matched keys of one batched lookup; callers pass catalog tables and columns, so a refusal is a host breach. */
function keysOf(outcome: DbKeyLookupOutcome | undefined, req: DbKeyLookup, what: string): string[] {
  if (outcome === undefined) throw new Error(`lab db plant: ${req.table} ${what} has no outcome`)
  if (outcome.kind === 'refused')
    throw new Error(`lab db plant: ${req.table} ${what} refused (${outcome.reason})`)
  return [...outcome.keys].sort(compareKeys)
}

/**
 * Every `pending` persona's exact-value hits (aligned with `personas`; value -> rows in `tables` order, keys sorted) in
 * two batched reads: ONE key lookup per table over every distinct value, then ONE select of only the matched rows'
 * cells, each matched per value by exact string equality (the binary text equality the lookup ran in SQL).
 */
async function exactHits(
  plant: DbPlant,
  graph: DbSchemaGraph,
  tables: readonly string[],
  personas: readonly LabPlantPersona[],
  pending: readonly number[],
  values: (p: LabPlantPersona) => readonly string[],
  signal: AbortSignal,
): Promise<Map<string, DbRowRef[]>[]> {
  const hitsOf = personas.map(() => new Map<string, DbRowRef[]>())
  const [first, ...rest] = [...new Set(pending.flatMap(p => values(personas[p]!)))]
  if (first === undefined) return hitsOf
  const scans = tables.flatMap(table => {
    const t = graph.tables.get(table)
    const pk = singlePkOf(graph, table)
    if (t === undefined || pk === null) return []
    const text = [...t.columns].filter(([n, c]) => c.valueClass === 'text' && n !== pk)
    const columns: [string, ...string[]] = [pk, ...text.map(([n]) => n)]
    return [{ pk, req: { table, columns, values: [first, ...rest] } satisfies DbKeyLookup }]
  })
  const found =
    scans.length === 0
      ? []
      : await plant.lookupKeys(
          scans.map(s => s.req),
          signal,
        )
  const matched = scans.flatMap(({ pk, req }, at) =>
    keysOf(found[at], req, 'key lookup').map(key => ({ pk, req, key })),
  )
  const selected =
    matched.length === 0
      ? []
      : await plant.selectRows(
          matched.map(m => ({
            table: m.req.table,
            keyColumn: m.pk,
            key: m.key,
            columns: m.req.columns,
          })),
          signal,
        )
  const cellsOf = matched.map(({ req }, at): ReadonlySet<string> => {
    const o = selected[at]
    if (o === undefined || o.kind === 'refused')
      throw new Error(`lab db plant: ${req.table} key select ${o?.reason ?? 'has no outcome'}`)
    return new Set(o.rows.flat().filter((c): c is string => c !== null))
  })
  for (const persona of pending)
    for (const value of values(personas[persona]!))
      hitsOf[persona]!.set(
        value,
        matched.flatMap(({ req, key }, at) =>
          cellsOf[at]!.has(value) ? [{ table: req.table, pk: key }] : [],
        ),
      )
  return hitsOf
}

/** One persona's exact-value stage: its decided outcome (`null`: undecided) and every row any of its values named. */
interface ExactStage {
  readonly outcome: StagedOutcome | null
  readonly hits: ReadonlySet<string>
}

/**
 * Exact values of the `pending` personas over `tables` in two batched reads (`exactHits`, aligned with `personas`): a persona's
 * identity row is the ONE row one of its values names; an ambiguous value is discarded, disagreeing values refuse it,
 * and no hit at all leaves it undecided.
 */
async function resolveExact(
  plant: DbPlant,
  graph: DbSchemaGraph,
  tables: readonly string[],
  personas: readonly LabPlantPersona[],
  pending: readonly number[],
  values: (p: LabPlantPersona) => readonly string[],
  signal: AbortSignal,
): Promise<ExactStage[]> {
  const hitsOf = await exactHits(plant, graph, tables, personas, pending, values, signal)
  const allHits = hitsOf.map(byValue => new Set([...byValue.values()].flat().map(rowId)))
  // A value naming one row in each of >= 2 tables, no row of which any other persona's value names (the veto).
  const disputed: Disputed[] = hitsOf.flatMap((byValue, persona) =>
    [...byValue].flatMap(([value, hits]) =>
      hits.length > 1 &&
      new Set(hits.map(h => h.table)).size === hits.length &&
      !allHits.some((other, at) => at !== persona && hits.some(h => other.has(rowId(h))))
        ? [{ persona, value, hits }]
        : [],
    ),
  )
  const settled = await disambiguate(plant, graph, disputed, signal)
  const settledOf = new Map(
    disputed.map((d, i) => [JSON.stringify([d.persona, d.value]), settled[i]]),
  )
  const staged = personas.map((_, persona) => {
    const resolved = new Map<string, DbRowRef>()
    const companions = new Map<string, DbRowRef[]>()
    const unsettled: (readonly DbRowRef[])[] = []
    for (const [value, hits] of hitsOf[persona]!) {
      const only: Settled | null | undefined =
        hits.length === 1
          ? { row: hits[0]!, facets: [] }
          : settledOf.get(JSON.stringify([persona, value]))
      if (only === undefined || only === null) {
        if (hits.length > 1) unsettled.push(hits)
        continue
      }
      resolved.set(rowId(only.row), only.row)
      companions.set(rowId(only.row), [...(companions.get(rowId(only.row)) ?? []), ...only.facets])
    }
    // A row a value settled as another row's 1:1 facet is that row's companion, never a disagreeing identity.
    const facetIds = new Set([...companions.values()].flat().map(rowId))
    const rows = [...resolved.values()].filter(r => !facetIds.has(rowId(r)))
    const facetsOf = (row: DbRowRef): DbRowRef[] => [
      ...new Map((companions.get(rowId(row)) ?? []).map(f => [rowId(f), f])).values(),
    ]
    return { rows, unsettled, facetsOf }
  })
  // Disagreeing rows of distinct tables no other persona's value names: candidates for one identity with 1:1 facets.
  const facetSets = staged.flatMap(({ rows }, persona) =>
    rows.length > 1 &&
    new Set(rows.map(r => r.table)).size === rows.length &&
    !allHits.some((other, at) => at !== persona && rows.some(r => other.has(rowId(r))))
      ? [{ persona, rows }]
      : [],
  )
  const facetRoots = await settleFacets(
    plant,
    graph,
    facetSets.map(f => f.rows),
    signal,
  )
  return staged.map(({ rows, unsettled, facetsOf }, persona): ExactStage => {
    const all = allHits[persona]!
    const ambiguous: ExactStage = {
      outcome: { kind: 'refused', reason: 'identity_ambiguous' },
      hits: all,
    }
    const resolvedTo = (row: DbRowRef, facets: readonly DbRowRef[] = []): ExactStage => ({
      outcome: { kind: 'row', row, facets },
      hits: all,
    })
    // One resolved row: an ambiguous value is discarded (it named this row among others, or nothing of its own).
    if (rows.length === 1) return resolvedTo(rows[0]!, facetsOf(rows[0]!))
    if (rows.length > 1) {
      const root = facetRoots[facetSets.findIndex(f => f.persona === persona)] ?? null
      if (root === null) return ambiguous
      const facets = rows.flatMap(r => [...(rowId(r) === rowId(root) ? [] : [r]), ...facetsOf(r)])
      return resolvedTo(root, [...new Map(facets.map(f => [rowId(f), f])).values()])
    }
    const [first, ...rest] = unsettled
    if (first === undefined) return { outcome: null, hits: all }
    // Every value ambiguous: only the ONE row all of them name (role-scoped principal tables) resolves the persona.
    const common = rest.reduce(
      (acc, hits) => acc.filter(r => hits.some(h => rowId(h) === rowId(r))),
      [...first],
    )
    return rest.length > 0 && common.length === 1 ? resolvedTo(common[0]!) : ambiguous
  })
}

/**
 * The ONE row of each set (aligned with `sets`; `null`: none) every other row of the set references through a declared
 * single-column FK to its single primary key whose column is alone a UNIQUE key or the primary key of the referencing
 * table (a 1:1 companion, catalog metadata only), read from the referencing row's own cell in ONE batched select.
 */
async function settleFacets(
  plant: DbPlant,
  graph: DbSchemaGraph,
  sets: readonly (readonly DbRowRef[])[],
  signal: AbortSignal,
): Promise<(DbRowRef | null)[]> {
  const oneToOne = (t: DbTableSchema, to: string): DbForeignKey[] => oneToOneFks(graph, t, to)
  const selects: { at: number; row: DbRowRef; req: DbRowSelect }[] = []
  for (const [at, rows] of sets.entries())
    for (const row of rows) {
      const t = graph.tables.get(row.table)!
      const columns = [
        ...new Set(rows.flatMap(r => (r === row ? [] : oneToOne(t, r.table).map(f => f.column)))),
      ]
      const [first, ...rest] = columns
      if (first === undefined) continue
      const keyColumn = singlePkOf(graph, row.table)!
      selects.push({
        at,
        row,
        req: { table: row.table, keyColumn, key: row.pk, columns: [first, ...rest] },
      })
    }
  const selected =
    selects.length === 0
      ? []
      : await plant.selectRows(
          selects.map(s => s.req),
          signal,
        )
  const cells = selects.map((s, i) => cellsOf(selected[i], s.req))
  return sets.map((rows, at) => {
    const references = (child: DbRowRef, parent: DbRowRef): boolean => {
      const i = selects.findIndex(s => s.at === at && s.row === child)
      const own = i === -1 ? null : cells[i]!
      return (
        own !== null &&
        oneToOne(graph.tables.get(child.table)!, parent.table).some(
          fk => own.get(fk.column) === parent.pk,
        )
      )
    }
    const roots = rows.filter(root => rows.every(r => r === root || references(r, root)))
    return roots.length === 1 ? roots[0]! : null
  })
}

/** One persona value's exact hits: one row in each of >= 2 tables, no row named by any other persona's value. */
interface Disputed {
  readonly persona: number
  readonly value: string
  readonly hits: readonly DbRowRef[]
}

/** Selected cells of one row (aligned with the request's columns); a refusal or missing outcome is a host breach. */
function cellsOf(
  outcome: DbRowSelectOutcome | undefined,
  req: DbRowSelect,
): Map<string, string | null> | null {
  if (outcome === undefined)
    throw new Error(`lab db plant: ${req.table} identity select has no outcome`)
  if (outcome.kind === 'refused')
    throw new Error(`lab db plant: ${req.table} identity select refused (${outcome.reason})`)
  const [only, ...more] = outcome.rows
  if (only === undefined || more.length > 0) return null
  return new Map(req.columns.map((c, k) => [c, only[k] ?? null] as const))
}

/** A disputed set's settled identity row and its 1:1 companions (empty: settled by catalog-key narrowing). */
interface Settled {
  readonly row: DbRowRef
  readonly facets: readonly DbRowRef[]
}

/**
 * The ONE row each disputed hit set settles to (aligned with `disputed`; `null`: still ambiguous), from catalog
 * declarations and the rows' own cells only (never a table or column name):
 *   1. declared 1:1 FK-parent dominance: the unique row every other row of the set reaches through 1:1 FK edges
 *      (`oneToOneFks`: a NOT NULL single-column UNIQUE or sole-primary-key FK column) among the set's own rows (a
 *      child's FK cell equal to the parent's primary key, one batched select); every other row is then a 1:1 companion
 *      of the root and settles as its facet. A non-UNIQUE FK (a parent shared by many children) is never an edge, so
 *      a shared parent row never becomes one persona's identity;
 *   2. else catalog-key narrowing: the unique row of the set whose table holds the value in its single-column primary
 *      key or a single-column UNIQUE text column (one batched lookup; the other rows are copies, never facets).
 * A row the select no longer finds exactly once leaves its set ambiguous (fail closed, neither rule applies).
 */
async function disambiguate(
  plant: DbPlant,
  graph: DbSchemaGraph,
  disputed: readonly Disputed[],
  signal: AbortSignal,
): Promise<(Settled | null)[]> {
  const fksAmong = (child: DbRowRef, hits: readonly DbRowRef[]): DbForeignKey[] => {
    const t = graph.tables.get(child.table)
    if (t === undefined) return []
    const parents = new Set(hits.flatMap(h => (h === child ? [] : [h.table])))
    return [...parents].flatMap(to => oneToOneFks(graph, t, to))
  }
  const selects: { at: number; row: DbRowRef; req: DbRowSelect }[] = []
  for (const [at, d] of disputed.entries())
    for (const row of d.hits) {
      const referenced = d.hits.flatMap(c =>
        fksAmong(c, d.hits).flatMap(fk => (fk.refTable === row.table ? [fk.refColumn] : [])),
      )
      const [first, ...rest] = [
        ...new Set([...fksAmong(row, d.hits).map(fk => fk.column), ...referenced]),
      ]
      if (first === undefined) continue
      const keyColumn = singlePkOf(graph, row.table)!
      selects.push({
        at,
        row,
        req: { table: row.table, keyColumn, key: row.pk, columns: [first, ...rest] },
      })
    }
  const selected =
    selects.length === 0
      ? []
      : await plant.selectRows(
          selects.map(s => s.req),
          signal,
        )
  const cells = new Map<string, Map<string, string | null> | null>()
  for (const [i, s] of selects.entries())
    cells.set(JSON.stringify([s.at, rowId(s.row)]), cellsOf(selected[i], s.req))
  const vanished = new Set(
    selects.flatMap(s => (cells.get(JSON.stringify([s.at, rowId(s.row)])) === null ? [s.at] : [])),
  )
  const dominant = disputed.map((d, at): DbRowRef | null => {
    const cellOf = (row: DbRowRef, column: string): string | null =>
      cells.get(JSON.stringify([at, rowId(row)]))?.get(column) ?? null
    return fkDominantRoot(d.hits, child =>
      d.hits.filter(parent =>
        fksAmong(child, d.hits).some(fk => {
          if (fk.refTable !== parent.table) return false
          const value = cellOf(child, fk.column)
          return value !== null && value === cellOf(parent, fk.refColumn)
        }),
      ),
    )
  })
  const keyed: { at: number; row: DbRowRef; req: DbKeyLookup }[] = []
  for (const [at, d] of disputed.entries()) {
    if (dominant[at] !== null || vanished.has(at)) continue
    for (const row of d.hits) {
      const t = graph.tables.get(row.table)!
      const pk = singlePkOf(graph, row.table)!
      const unique = t.uniqueKeys.flatMap(k =>
        k.length === 1 && k[0] !== pk && t.columns.get(k[0]!)?.valueClass === 'text' ? [k[0]!] : [],
      )
      keyed.push({
        at,
        row,
        req: { table: row.table, columns: [pk, ...unique], values: [d.value] },
      })
    }
  }
  const keyHits =
    keyed.length === 0
      ? []
      : await plant.lookupKeys(
          keyed.map(k => k.req),
          signal,
        )
  return disputed.map((d, at): Settled | null => {
    if (vanished.has(at)) return null
    const root = dominant[at]
    if (root !== null && root !== undefined)
      return { row: root, facets: d.hits.filter(h => rowId(h) !== rowId(root)) }
    const onKey = keyed.flatMap((k, i) =>
      k.at === at && keysOf(keyHits[i], k.req, 'key narrowing').includes(k.row.pk) ? [k.row] : [],
    )
    return onKey.length === 1 ? { row: onKey[0]!, facets: [] } : null
  })
}

/**
 * Credential-principal stage (module doc) over the principal tables in ONE batched read (aligned with `personas`;
 * `null`: no principal, or no catalog-key row names it). A persona holding >= 2 different principals, a value naming
 * >= 2 rows of one table, or rows of >= 2 tables no single declared FK parent dominates, refuses `identity_ambiguous`.
 */
async function resolveCredentials(
  plant: DbPlant,
  graph: DbSchemaGraph,
  principals: readonly string[],
  personas: readonly LabPlantPersona[],
  signal: AbortSignal,
): Promise<(StagedOutcome | null)[]> {
  const values = personas.map(principalValuesOf)
  const reqs: { persona: number; req: DbKeyLookup }[] = []
  for (const [persona, [value, ...more]] of values.entries()) {
    if (value === undefined || more.length > 0) continue
    for (const table of principals) {
      const columns = catalogKeyColumns(graph, table)
      if (columns.length > 0) reqs.push({ persona, req: { table, columns, values: [value] } })
    }
  }
  const found =
    reqs.length === 0
      ? []
      : await plant.lookupKeys(
          reqs.map(r => r.req),
          signal,
        )
  const hitsOf = personas.map(() => new Map<string, DbRowRef>())
  for (const [at, r] of reqs.entries())
    for (const pk of keysOf(found[at], r.req, 'credential lookup'))
      hitsOf[r.persona]!.set(rowId({ table: r.req.table, pk }), { table: r.req.table, pk })
  const disputed: Disputed[] = hitsOf.flatMap((byRow, persona) => {
    const hits = [...byRow.values()]
    return hits.length > 1 && new Set(hits.map(h => h.table)).size === hits.length
      ? [{ persona, value: values[persona]![0]!, hits }]
      : []
  })
  // Every hit is already a catalog-key hit, so `disambiguate` settles a set only by declared 1:1 FK-parent dominance.
  const settled = await disambiguate(plant, graph, disputed, signal)
  const settledOf = new Map(disputed.map((d, i) => [d.persona, settled[i] ?? null]))
  return personas.map((_, persona): StagedOutcome | null => {
    if (values[persona]!.length > 1) return { kind: 'refused', reason: 'identity_ambiguous' }
    const [only, ...more] = hitsOf[persona]!.values()
    if (only === undefined) return null
    const one: Settled | null =
      more.length === 0 ? { row: only, facets: [] } : (settledOf.get(persona) ?? null)
    return one === null
      ? { kind: 'refused', reason: 'identity_ambiguous' }
      : { kind: 'row', row: one.row, facets: one.facets }
  })
}

/** A persona's exact-value outcome joined with its credential-principal outcome (disagreeing rows refuse). */
function joinCredential(
  exact: StagedOutcome | null,
  credential: StagedOutcome | null,
): StagedOutcome | null {
  if (credential === null) return exact
  if (exact === null || credential.kind === 'refused') return credential
  if (exact.kind === 'refused') return exact
  // The credential agrees when it names the identity row or one of its 1:1 facets.
  const named = [exact.row, ...exact.facets].map(rowId)
  if (named.includes(rowId(credential.row))) return exact
  return { kind: 'refused', reason: 'identity_ambiguous' }
}

/**
 * Cross-tenant collision veto: a row a credential principal resolved that a persona of another tenant (or a tenant-less
 * persona) also resolves to is no one's identity; every holder refuses `identity_shared` (`credential_row_shared`).
 */
function vetoSharedCredentialRows(
  personas: readonly LabPlantPersona[],
  outcomes: (StagedOutcome | null)[],
  credential: readonly (StagedOutcome | null)[],
): void {
  const vetoed = new Map<number, string>()
  for (const [at, c] of credential.entries()) {
    if (c?.kind !== 'row') continue
    const holders = outcomes.flatMap((o, other) =>
      o?.kind === 'row' && rowId(o.row) === rowId(c.row) ? [other] : [],
    )
    const tenant = personas[at]!.tenant
    if (
      holders.length > 1 &&
      (tenant === null || holders.some(h => personas[h]!.tenant !== tenant))
    )
      for (const h of holders) vetoed.set(h, c.row.table)
  }
  for (const [at, table] of vetoed)
    outcomes[at] = {
      kind: 'refused',
      reason: 'identity_shared',
      shared: { kind: 'credential_row_shared', table },
    }
}

/**
 * Attested-value stage over every single-primary-key table no declared FK references (module doc), deciding only the
 * personas no principal stage decided. Every persona's attested values are looked up (one read), so a row ANY other
 * persona's value also names (even ambiguously, even a persona resolved elsewhere) is never one persona's identity.
 */
async function resolveUnreferenced(
  plant: DbPlant,
  graph: DbSchemaGraph,
  principals: readonly string[],
  personas: readonly LabPlantPersona[],
  outcomes: (StagedOutcome | null)[],
  signal: AbortSignal,
): Promise<void> {
  const pending = outcomes.flatMap((o, persona) => (o === null ? [persona] : []))
  if (pending.length === 0) return
  const referenced = new Set(principals)
  const tables = [...graph.tables.keys()].filter(t => !referenced.has(t)).sort()
  // The operator's own handle is a chosen name, never an attested value: it never names a row outside the principals.
  const attested = (p: LabPlantPersona) => valuesOf(p).filter(v => v !== p.handle.trim())
  const all = personas.map((_, persona) => persona)
  const found = await resolveExact(plant, graph, tables, personas, all, attested, signal)
  for (const persona of pending) {
    const { outcome } = found[persona]!
    const shared =
      outcome?.kind === 'row' &&
      found.some((f, other) => other !== persona && f.hits.has(rowId(outcome.row)))
    outcomes[persona] = shared ? { kind: 'refused', reason: 'identity_ambiguous' } : outcome
  }
}

/**
 * Every resolved identity row joined with its genuine 1:1 companions, whichever stage resolved it (a single value, the
 * all-ambiguous intersection, a credential principal): for each table declaring a `oneToOneFks` edge to the identity
 * row's table (a NOT NULL single-column UNIQUE or sole-primary-key FK column, so the identity row holds at most one such
 * child), the row whose own FK cell equals the identity row's key, all in ONE batched lookup. An edge naming >= 2 rows
 * (the catalog's UNIQUE promise broken) adds nothing, a non-UNIQUE (shared) FK is never an edge, and a companion row
 * another persona's identity row or facet names is never added (fail closed toward no facet).
 */
async function withOneToOneFacets(
  plant: DbPlant,
  graph: DbSchemaGraph,
  staged: readonly StagedOutcome[],
  signal: AbortSignal,
): Promise<StagedOutcome[]> {
  const reqs: { at: number; req: DbKeyLookup }[] = []
  for (const [at, o] of staged.entries()) {
    if (o.kind !== 'row') continue
    for (const [table, t] of graph.tables)
      for (const fk of oneToOneFks(graph, t, o.row.table))
        if (singlePkOf(graph, table) !== null)
          reqs.push({ at, req: { table, columns: [fk.column], values: [o.row.pk] } })
  }
  if (reqs.length === 0) return [...staged]
  const found = await plant.lookupKeys(
    reqs.map(r => r.req),
    signal,
  )
  const discovered = staged.map((): DbRowRef[] => [])
  for (const [i, r] of reqs.entries()) {
    const [only, ...more] = keysOf(found[i], r.req, 'facet lookup')
    if (only !== undefined && more.length === 0)
      discovered[r.at]!.push({ table: r.req.table, pk: only })
  }
  const named = staged.map(o =>
    o.kind === 'row' ? new Set([o.row, ...o.facets].map(rowId)) : new Set<string>(),
  )
  const claimed = (f: DbRowRef, at: number): boolean =>
    named.some((n, other) => other !== at && n.has(rowId(f))) ||
    discovered.some((d, other) => other !== at && d.some(g => rowId(g) === rowId(f)))
  return staged.map((o, at): StagedOutcome => {
    if (o.kind !== 'row') return o
    const own = discovered[at]!.filter(f => rowId(f) !== rowId(o.row) && !claimed(f, at))
    return { ...o, facets: [...new Map([...o.facets, ...own].map(f => [rowId(f), f])).values()] }
  })
}

/**
 * Every persona's identity row (aligned with `personas`): exact values in two reads, credential principals in ONE more
 * (+ <= 2 FK-dominance reads), the unreferenced-table exact stage in <= 1 more, the 1:1 facet lookup in <= 1 more, the
 * tenant-root walk in 3 more.
 */
export async function resolveIdentities(
  plant: DbPlant,
  graph: DbSchemaGraph,
  personas: readonly LabPlantPersona[],
  signal: AbortSignal,
): Promise<IdentityOutcome[]> {
  const principals = [
    ...new Set([...graph.tables.values()].flatMap(t => t.foreignKeys.map(f => f.refTable))),
  ].sort()
  // No declared FK anywhere: no table is a principal, so nothing is attributable (never a soft-FK guess on key shapes).
  if (principals.length === 0)
    return personas.map((): IdentityOutcome => ({
      kind: 'refused',
      reason: 'no_declared_fk_graph',
    }))
  const all = personas.map((_, persona) => persona)
  const principal = await resolveExact(plant, graph, principals, personas, all, valuesOf, signal)
  const credential = await resolveCredentials(plant, graph, principals, personas, signal)
  const outcomes = principal.map((p, at) => joinCredential(p.outcome, credential[at]!))
  await resolveUnreferenced(plant, graph, principals, personas, outcomes, signal)
  vetoSharedCredentialRows(personas, outcomes, credential)
  const staged = await withOneToOneFacets(
    plant,
    graph,
    outcomes.map((o): StagedOutcome => o ?? { kind: 'refused', reason: 'identity_unresolved' }),
    signal,
  )
  const rows = staged.flatMap((o, at) => (o.kind === 'row' ? [{ at, row: o.row }] : []))
  const walked = await resolveTenantRoots(
    plant,
    graph,
    rows.map(({ at, row }) => ({ persona: personas[at]!, row })),
    signal,
  )
  const walkOf = new Map(rows.map(({ at }, i) => [at, walked[i]!]))
  return staged.map((o, at): IdentityOutcome => {
    if (o.kind === 'refused') return o
    const walk = walkOf.get(at)!
    return walk.kind === 'shared'
      ? {
          kind: 'refused',
          reason: 'identity_shared',
          shared: { kind: 'multi_tenant_root_shared', rootTable: walk.rootTable },
        }
      : { kind: 'row', row: o.row, facets: o.facets, tenantRoots: walk.roots }
  })
}
