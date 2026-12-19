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
 *     persona's value names, settles to the declared FK parent every other named row reaches through FK edges among
 *     those rows' own cells, else to the one named row matched on its table's single-column primary key / UNIQUE text
 *     column (`disambiguate`); any other shape stays ambiguous;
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
 * Every resolved identity row then gets its proven exclusive tenant-root rows (`lab-db-plant-tenant-root.ts`); an
 * identity row holding several rows of a proven tenant-root table refuses the persona as `identity_shared`. A catalog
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
import type { LabPlantIdentityRefusalReason, LabPlantPersona } from './lab-db-plant-startup.ts'
import { resolveTenantRoots } from './lab-db-plant-tenant-root.ts'

export type IdentityOutcome =
  | {
      readonly kind: 'row'
      readonly row: DbRowRef
      /** The identity row's 1:1 UNIQUE-FK companion rows its persona's own values also named (empty: none). */
      readonly facets: readonly DbRowRef[]
      /** The identity row's proven exclusive tenant-root rows (empty: none proven). */
      readonly tenantRoots: readonly DbRowRef[]
    }
  | { readonly kind: 'refused'; readonly reason: LabPlantIdentityRefusalReason }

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
const identityRow = (row: DbRowRef): IdentityRow => ({ kind: 'row', row, facets: [] })
type StagedOutcome = IdentityRow | Extract<IdentityOutcome, { kind: 'refused' }>

/** Matched keys of one batched lookup; callers pass catalog tables and columns, so a refusal is a host breach. */
function keysOf(outcome: DbKeyLookupOutcome | undefined, req: DbKeyLookup, what: string): string[] {
  if (outcome === undefined) throw new Error(`lab db plant: ${req.table} ${what} has no outcome`)
  if (outcome.kind === 'refused')
    throw new Error(`lab db plant: ${req.table} ${what} refused (${outcome.reason})`)
  return [...outcome.keys].sort(compareKeys)
}

/** One persona's exact-value stage: its decided outcome (`null`: undecided) and every row any of its values named. */
interface ExactStage {
  readonly outcome: StagedOutcome | null
  readonly hits: ReadonlySet<string>
}

/**
 * Exact values of the `pending` personas over `tables` in ONE batched read (aligned with `personas`): a persona's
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
  const exact: { persona: number; value: string; req: DbKeyLookup }[] = []
  for (const persona of pending)
    for (const value of values(personas[persona]!))
      for (const table of tables) {
        const t = graph.tables.get(table)
        const pk = singlePkOf(graph, table)
        if (t === undefined || pk === null) continue
        const text = [...t.columns].filter(([n, c]) => c.valueClass === 'text' && n !== pk)
        exact.push({
          persona,
          value,
          req: { table, columns: [pk, ...text.map(([n]) => n)], values: [value] },
        })
      }
  const found =
    exact.length === 0
      ? []
      : await plant.lookupKeys(
          exact.map(e => e.req),
          signal,
        )
  const hitsOf = personas.map((_, persona) => {
    const hitsByValue = new Map<string, DbRowRef[]>()
    for (const [at, e] of exact.entries()) {
      if (e.persona !== persona) continue
      const hits = hitsByValue.get(e.value) ?? []
      for (const pk of keysOf(found[at], e.req, 'key lookup')) hits.push({ table: e.req.table, pk })
      hitsByValue.set(e.value, hits)
    }
    return hitsByValue
  })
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
    const unsettled: (readonly DbRowRef[])[] = []
    for (const [value, hits] of hitsOf[persona]!) {
      const only = hits.length === 1 ? hits[0]! : settledOf.get(JSON.stringify([persona, value]))
      if (only !== undefined && only !== null) resolved.set(rowId(only), only)
      else if (hits.length > 1) unsettled.push(hits)
    }
    return { rows: [...resolved.values()], unsettled }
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
  return staged.map(({ rows, unsettled }, persona): ExactStage => {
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
    if (rows.length === 1) return resolvedTo(rows[0]!)
    if (rows.length > 1) {
      const root = facetRoots[facetSets.findIndex(f => f.persona === persona)] ?? null
      return root === null
        ? ambiguous
        : resolvedTo(
            root,
            rows.filter(r => rowId(r) !== rowId(root)),
          )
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
  const oneToOne = (t: DbTableSchema, to: string): DbForeignKey[] =>
    t.foreignKeys.filter(
      fk =>
        fk.refTable === to &&
        singlePkOf(graph, to) === fk.refColumn &&
        ((t.primaryKey.length === 1 && t.primaryKey[0] === fk.column) ||
          t.uniqueKeys.some(k => k.length === 1 && k[0] === fk.column)),
    )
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

/**
 * The ONE row each disputed hit set settles to (aligned with `disputed`; `null`: still ambiguous), from catalog
 * declarations and the rows' own cells only (never a table or column name):
 *   1. declared FK-parent dominance: the unique row every other row of the set reaches through declared single-column
 *      FK edges among the set's own rows (a child's FK cell equal to the parent's referenced cell, one batched select);
 *   2. else catalog-key narrowing: the unique row of the set whose table holds the value in its single-column primary
 *      key or a single-column UNIQUE text column (one batched lookup).
 * A row the select no longer finds exactly once leaves its set ambiguous (fail closed, neither rule applies).
 */
async function disambiguate(
  plant: DbPlant,
  graph: DbSchemaGraph,
  disputed: readonly Disputed[],
  signal: AbortSignal,
): Promise<(DbRowRef | null)[]> {
  const fksAmong = (child: DbRowRef, hits: readonly DbRowRef[]): DbForeignKey[] =>
    (graph.tables.get(child.table)?.foreignKeys ?? []).filter(fk =>
      hits.some(h => h !== child && h.table === fk.refTable),
    )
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
  return disputed.map((_, at): DbRowRef | null => {
    if (vanished.has(at)) return null
    if (dominant[at] !== null) return dominant[at]!
    const onKey = keyed.flatMap((k, i) =>
      k.at === at && keysOf(keyHits[i], k.req, 'key narrowing').includes(k.row.pk) ? [k.row] : [],
    )
    return onKey.length === 1 ? onKey[0]! : null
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
  // Every hit is already a catalog-key hit, so `disambiguate` settles a set only by declared FK-parent dominance.
  const settled = await disambiguate(plant, graph, disputed, signal)
  const settledOf = new Map(disputed.map((d, i) => [d.persona, settled[i] ?? null]))
  return personas.map((_, persona): StagedOutcome | null => {
    if (values[persona]!.length > 1) return { kind: 'refused', reason: 'identity_ambiguous' }
    const [only, ...more] = hitsOf[persona]!.values()
    if (only === undefined) return null
    const row = more.length === 0 ? only : (settledOf.get(persona) ?? null)
    return row === null ? { kind: 'refused', reason: 'identity_ambiguous' } : identityRow(row)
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
 * persona) also resolves to is no one's identity; every holder refuses `identity_shared`.
 */
function vetoSharedCredentialRows(
  personas: readonly LabPlantPersona[],
  outcomes: (StagedOutcome | null)[],
  credential: readonly (StagedOutcome | null)[],
): void {
  const vetoed = new Set<number>()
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
      for (const h of holders) vetoed.add(h)
  }
  for (const at of vetoed) outcomes[at] = { kind: 'refused', reason: 'identity_shared' }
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
 * Every persona's identity row (aligned with `personas`): exact values in ONE read, credential principals in ONE more
 * (+ <= 2 FK-dominance reads), the unreferenced-table exact stage in <= 1 more, the tenant-root walk in 3 more.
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
  const staged = outcomes.map(
    (o): StagedOutcome => o ?? { kind: 'refused', reason: 'identity_unresolved' },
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
      ? { kind: 'refused', reason: 'identity_shared' }
      : { kind: 'row', row: o.row, facets: o.facets, tenantRoots: walk.roots }
  })
}
