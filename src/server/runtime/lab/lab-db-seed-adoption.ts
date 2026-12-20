/**
 * Lab DB seed adoption (`layer: runtime`, `lab-db-plant-startup.ts` sibling): attests PRE-EXISTING seed rows (a lab's
 * own SQL fixtures that already hold an operator-declared host-grammar marker) as lossless `PlantedRowCustody`, so a
 * private object the scan never created over HTTP still carries host DB custody (`persona.plantedRows`).
 *
 * The operator only names `{ persona, plaintext }`; the host never trusts that string. A marker is adopted only when the
 * live lab DB itself proves every fact the custody row states, through the same `DbPlant` port and SANDBOX-RULE argv
 * the startup plant uses (read-only selects, nothing is written):
 *   1. the marker matches the host marker grammar (`HOST_MARKER_RE`: a `kovo_tc_` / `kovo_rb_` high-entropy token);
 *   2. exactly ONE row of ONE lab database holds it as the whole value of a text cell (binary-exact lookup over every
 *      text / JSON column of every single-primary-key table, each read in its engine text form); a row holding it in
 *      several columns adopts the first of them by column name (one row, one owner: the column is only the readback
 *      cell). Several rows (`row_ambiguous`) narrow to one only from host-read facts: EVERY located row is proven the
 *      owner's (rules 3-6 each) and ONE of them is the declared FK parent every other located row reaches through FK
 *      edges among their own cells (an object and its owner-only dependents), or the owner's own host-`2xx` readback of
 *      an operator-declared route shows the marker on exactly ONE of them (`lab-db-seed-adoption-owner-readback.ts`);
 *      anything else stays ambiguous. Only when
 *      NO row of that
 *      database holds it whole, the one fallback is a binary containment lookup (`lookupContainingKeys`) under the
 *      same uniqueness rules: exactly one row may contain it at all, and in exactly one column it must stand as a
 *      whole host-marker-alphabet token (`[A-Za-z0-9_-]` run: `uploads/<marker>.pdf`, `Title: <marker>`), never
 *      as the prefix of a longer token;
 *   3. the row is owned by the persona: it IS the persona's resolved identity row (`resolveIdentities`) or one of its
 *      1:1 facets, or one of its declared single-column FKs references one of those rows or one of the persona's proven
 *      exclusive tenant roots, and EVERY other direct FK parent that is a non-owner row of a principal table is itself
 *      owner-anchored: its own FK-ancestor walk (`principal_parent`, `lab-db-seed-adoption-fk-walk.ts`) reaches an
 *      owner anchor and no foreign anchor (a row shared under a non-owner parent is never one owner's: `U7` / rule 4);
 *   4. no declared FK of the row references another persona's identity row, or a tenant root of a persona outside the
 *      owner's tenant (a shared / foreign row is never one owner's private object);
 *   5. only when rule 3 finds no owner FK, the row's multi-hop FK-ancestor walk (`lab-db-seed-adoption-fk-walk.ts`)
 *      must reach an owner anchor and no foreign anchor of rule 4 (such a row carries no direct owner FK edge, so its
 *      `fkParents` is empty), and rule 3's non-owner principal parents must each be owner-anchored all the same;
 *   6. while a persona outside the owner's tenant has no resolved identity row, its own identity / tenant-root row is
 *      unknown: the row itself, a direct FK parent (rule 3), or any walked row (rule 5) that is a non-owner row of a
 *      principal table (one holding a resolved persona's identity row or proven tenant root) refuses
 *      `owner_fk_unproven` (it may be the unresolved outsider's: never assumed either way), and the walk must reach
 *      one of the owner's proven tenant roots (the owner's identity row alone proves nothing). A direct owner FK
 *      never outranks this: a row shared with the unresolved outsider (e.g. its creator row) is not one owner's.
 * Any doubt refuses with a typed reason (nothing is emitted; an `owner_identity_unresolved` row also names the owner's
 * underlying identity refusal as `identityReason`, an `owner_fk_unproven` row its `U1`-`U6` sub-reason as
 * `unprovenReason`: `OwnerFkUnprovenReason`, and what blocked it as `blockedBy`: `OwnerFkBlockedBy`); a marker found
 * in several databases is ambiguous. A discovered candidate database that fails introspection (an unreachable sidecar)
 * is isolated (`partitionReachableDatabases`), never trusted: no row of it is ever adopted, it is reported as a warning
 * in `unreachable`, and the reachable databases are still verified, so a marker located in exactly one row of a
 * reachable database adopts under rules 1-6, while a marker no reachable database holds is never proven absent
 * (`database_unverified`; with zero reachable databases every request refuses that way). A discovery gap (a container
 * or server whose databases could not even be enumerated) names no database to isolate: while one stands, neither an
 * adoption nor an absence is provable (`database_unverified`), the unknown database may hold the marker too.
 */
import { HOST_MARKER_RE } from '../../../domain/seed-recipe.ts'
import {
  sealPlantedRow,
  type PersonaPlantedRow,
  type PlantedFkEdge,
  type SealedPlantedRow,
} from '../../../domain/persona.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  createDbPlant,
  listOtherPostgresDatabases,
  type DbConnection,
  type DbKeyLookup,
  type DbKeyLookupOutcome,
  type DbPlant,
  type DbPlantExecutor,
  type DbRowRef,
  type DbSchemaGraph,
  type DbTableSchema,
} from './db-plant.ts'
import { singlePkOf } from './db-plant-reads.ts'
import { fkDominantRoot, resolveIdentities, type IdentityOutcome } from './lab-db-plant-identity.ts'
import {
  narrowByOwnerReadback,
  type OwnerReadbackPort,
} from './lab-db-seed-adoption-owner-readback.ts'
import {
  rowKey,
  walkOwnership,
  type OwnershipAnchors,
  type OwnershipWalkInput,
  type OwnershipWalkOutcome,
  type WalkStart,
  type WalkUnprovenReason,
} from './lab-db-seed-adoption-fk-walk.ts'
import {
  labDbConnections,
  type LabDbPlantSkipReason,
  type LabDbScope,
  type LabPlantIdentityRefusalReason,
  type LabPlantPersona,
} from './lab-db-plant-startup.ts'

/** One operator adoption request: the persona that owns a pre-existing seed row holding `plaintext`. */
export interface LabSeedAdoptionRequest {
  readonly persona: string
  readonly plaintext: string
}

export type LabSeedAdoptionRefusal =
  | 'marker_not_host_grammar'
  | 'persona_unknown'
  | 'row_absent'
  | 'row_ambiguous'
  | 'owner_identity_unresolved'
  | 'owner_fk_unproven'
  | 'owner_fk_foreign'
  | 'database_unverified'

/**
 * Which rule-5/6 condition left a row `owner_fk_unproven` (telemetry only: every code refuses alike). Hop 1 (`ownership`):
 *   - `U1`: an outsider is unresolved and the marker row itself is a non-owner row of a principal table;
 *   - `U2`: an outsider is unresolved and a direct FK parent is a non-owner row of a principal table (checked before any
 *     direct owner FK);
 *   - `U3`: an outsider is unresolved, no direct owner FK, and the owner has no proven tenant root to walk to;
 * the multi-hop walk's `U4`-`U6` (`WalkUnprovenReason`, `lab-db-seed-adoption-fk-walk.ts`), and
 *   - `U7`: every outsider resolved, but a direct FK parent that is a non-owner row of a principal table reaches no
 *     owner anchor through its own FK ancestors (rule 3: a row shared under that parent is not the owner's alone).
 */
export type OwnerFkUnprovenReason = 'U1' | 'U2' | 'U3' | WalkUnprovenReason | 'U7'

/**
 * What blocked an `owner_fk_unproven` proof (telemetry only, never a verdict input; never a key or marker value):
 *   - `unresolvedOutsiders`: handles of the outsider personas with no resolved identity row (`U1`-`U5`'s unknown
 *     anchors; empty for `U6`);
 *   - `tables`: sorted distinct tables of the rows that stopped the proof: `U1` the marker row's, `U2` its non-owner
 *     principal FK parents', `U4` the walked non-owner principal rows'; `U3` / `U5` / `U6` / `U7` every table the proof
 *     reached (`U3`: the marker row's FK parents; `U7`: the unanchored parent's walk).
 */
export interface OwnerFkBlockedBy {
  readonly unresolvedOutsiders: readonly string[]
  readonly tables: readonly string[]
}

/**
 * A typed refusal: `owner_identity_unresolved` carries the owner's underlying identity refusal (`identityReason`:
 * `no_declared_fk_graph`, `identity_ambiguous`, `identity_shared`, `identity_unresolved`) and `owner_fk_unproven` its
 * sub-reason (`unprovenReason`, `OwnerFkUnprovenReason`) for the report rows.
 */
type Refusal =
  | {
      readonly reason: Exclude<
        LabSeedAdoptionRefusal,
        'owner_identity_unresolved' | 'owner_fk_unproven'
      >
    }
  | {
      readonly reason: 'owner_identity_unresolved'
      readonly identityReason: LabPlantIdentityRefusalReason
    }
  | {
      readonly reason: 'owner_fk_unproven'
      readonly unprovenReason: OwnerFkUnprovenReason
      readonly blockedBy: OwnerFkBlockedBy
    }

/** How the adopted cell holds the marker: its whole value, or one standalone token of a longer value (rule 2). */
export type MarkerMatch = 'whole_cell' | 'embedded_token'

/** One request's outcome (the marker plaintext itself is never part of a report row). */
export type LabSeedAdoptionRow =
  | {
      readonly persona: string
      readonly status: 'adopted'
      readonly table: string
      readonly pkCol: string
      readonly markerCol: string
      readonly pk: string
      readonly markerMatch: MarkerMatch
    }
  | ({
      readonly persona: string
      readonly status: 'refused'
      /** The table the refused marker was located in (`null`: never located in one table). */
      readonly table: string | null
    } & Refusal)

export type LabSeedAdoptionOutcome =
  | {
      readonly kind: 'adopted'
      readonly rows: readonly LabSeedAdoptionRow[]
      /** Host custody only (persona files); never printed. Each owner's adopted row handles. */
      readonly adoptedRowsByPersona: ReadonlyMap<string, readonly PersonaPlantedRow[]>
      /**
       * Candidate databases / containers never checked: discovery gaps (non-empty: no request is adopted or proven
       * absent) and isolated sidecar warnings (`<engine>@<container>:<db>: <reason>`: never adopted from, absence unproven).
       */
      readonly unreachable: readonly string[]
    }
  | { readonly kind: 'skipped'; readonly reason: LabDbPlantSkipReason; readonly detail: string }

export interface LabSeedAdoptionInput {
  readonly exec: DbPlantExecutor
  readonly scope: LabDbScope
  /** Every bundle persona (the owner AND the foreign-reference witnesses). */
  readonly personas: readonly LabPlantPersona[]
  readonly requests: readonly LabSeedAdoptionRequest[]
  /** The operator's per-marker owner readback route (`row_ambiguous` host-`2xx` narrowing), or none declared. */
  readonly ownerReadback: OwnerReadbackPort
  readonly signal: AbortSignal
}

/** A lossless adopted custody row (the sealed `PersonaPlantedRow` custody variant). */
type AdoptedRow = SealedPlantedRow

/** One database's verdict for one request: the attested custody row, absent here, or a typed refusal. */
type DbVerdict =
  | { readonly kind: 'row'; readonly row: AdoptedRow; readonly match: MarkerMatch }
  | { readonly kind: 'absent' }
  | ({
      readonly kind: 'refused'
      /** The located row's table (`null`: the marker matched rows of several tables). */
      readonly table: string | null
    } & Refusal)

const ABSENT: DbVerdict = { kind: 'absent' }
const refused = (refusal: Refusal, table: string | null): DbVerdict => ({
  kind: 'refused',
  ...refusal,
  table,
})

/**
 * Text and JSON columns of a single-primary-key table a marker may sit in (never the key itself). Every lookup and
 * select reads a cell through the dialect's text cast (`DbPlant` `asText` / `equals` / `contains`), so a JSON cell is
 * matched by its engine-serialized text form: a marker stored as a JSON string value never equals that whole form (it
 * is quoted), so it is located only by the containment fallback and must stand there as one whole token (rule 2).
 */
function markerColumns(graph: DbSchemaGraph, table: string): string[] {
  const t = graph.tables.get(table)
  const pk = singlePkOf(graph, table)
  if (t === undefined || pk === null) return []
  return [...t.columns]
    .filter(([n, c]) => n !== pk && (c.valueClass === 'text' || c.valueClass === 'json'))
    .map(([n]) => n)
}

/** True when `cell` holds `marker` the way `match` names (rule 2): the whole value, or one whole alphabet token. */
function cellHolds(cell: string | null | undefined, marker: string, match: MarkerMatch): boolean {
  if (cell === null || cell === undefined) return false
  switch (match) {
    case 'whole_cell':
      return cell === marker
    case 'embedded_token':
      // @syntactic-regex: split at every char outside the host marker alphabet (HOST_MARKER_RE body `[A-Za-z0-9_-]`)
      return cell !== marker && cell.split(/[^A-Za-z0-9_-]+/).includes(marker)
    default:
      return assertNever(match, 'MarkerMatch')
  }
}

type Tables = readonly (readonly [string, DbTableSchema])[]

/** Every value's located rows over every marker-bearing table through one batched `lookup` read. */
async function lookupRows(
  lookup: (reqs: readonly DbKeyLookup[], signal: AbortSignal) => Promise<DbKeyLookupOutcome[]>,
  graph: DbSchemaGraph,
  tables: Tables,
  values: readonly string[],
  signal: AbortSignal,
): Promise<DbRowRef[][]> {
  const lookups: DbKeyLookup[] = values.flatMap(value =>
    tables.map(([table]) => ({ table, columns: markerColumns(graph, table), values: [value] })),
  )
  const found = lookups.length === 0 ? [] : await lookup(lookups, signal)
  return values.map((_, i) =>
    tables.flatMap(([table], j) => {
      const o = found[i * tables.length + j]
      if (o === undefined || o.kind === 'refused')
        throw new Error(`seed adoption: ${table} lookup refused`)
      return o.keys.map(pk => ({ table, pk }))
    }),
  )
}

/**
 * The FK edges of one row (declared single-column FKs to the referenced table's own primary key) and their parent rows,
 * read from the row's own cells.
 */
function fkEdgesOf(
  graph: DbSchemaGraph,
  t: DbTableSchema,
  cells: ReadonlyMap<string, string | null>,
): PlantedFkEdge[] {
  return t.foreignKeys.flatMap(fk => {
    const value = cells.get(fk.column)
    if (singlePkOf(graph, fk.refTable) !== fk.refColumn || value === null || value === undefined)
      return []
    return [
      { fkCol: fk.column, parentTable: fk.refTable, parentPkCol: fk.refColumn, parentPk: value },
    ]
  })
}

/** Hop-1 ownership of a located row (rules 3-6 of the module doc). */
type Ownership =
  | { readonly kind: 'owned'; readonly edges: readonly PlantedFkEdge[] }
  | ({ readonly kind: 'refused' } & Refusal)
  /**
   * Walks over these anchors decide: the marker row's own multi-hop walk when hop 1 found no owner FK (`edges` empty,
   * rule 5), and one FK-ancestor walk per non-owner principal parent (`sharedParents`, rule 3), every one owned.
   */
  | {
      readonly kind: 'walk'
      readonly anchors: OwnershipAnchors
      /** The unresolved outsiders' handles (the walk's `blockedBy`). */
      readonly unresolvedOutsiders: readonly string[]
      /** The direct owner FK edges hop 1 proved (empty: none, so the marker row itself is walked). */
      readonly edges: readonly PlantedFkEdge[]
      /** Direct FK parents that are non-owner rows of a principal table: each must be owner-anchored (rule 3). */
      readonly sharedParents: readonly DbRowRef[]
    }

const sortedTables = (tables: Iterable<string>): string[] => [...new Set(tables)].sort()

/** Ownership of a located row (rules 3-6 of the module doc): the owning FK edges, the walk to run, or the refusal. */
function ownership(
  row: DbRowRef,
  edges: readonly PlantedFkEdge[],
  owner: LabPlantPersona,
  identities: ReadonlyMap<LabPlantPersona, IdentityOutcome>,
): Ownership {
  // Outsider personas without an identity row: their link to the row is undisprovable by anchor.
  const unresolvedOutsiders: string[] = []
  const unproven = (
    unprovenReason: OwnerFkUnprovenReason,
    tables: Iterable<string>,
  ): Ownership => ({
    kind: 'refused',
    reason: 'owner_fk_unproven',
    unprovenReason,
    blockedBy: {
      unresolvedOutsiders: [...unresolvedOutsiders].sort(),
      tables: sortedTables(tables),
    },
  })
  const self = identities.get(owner)
  if (self === undefined) throw new Error('seed adoption: owner persona has no identity outcome')
  if (self.kind === 'refused')
    return { kind: 'refused', reason: 'owner_identity_unresolved', identityReason: self.reason }
  const foreign = new Set<string>()
  // Tables holding any resolved persona's identity row or proven tenant root (rule 5's principal tables).
  const principalTables = new Set<string>()
  for (const [p, identity] of identities) {
    const outsider = p !== owner && (p.tenant === null || p.tenant !== owner.tenant)
    if (identity.kind !== 'row') {
      if (outsider) unresolvedOutsiders.push(p.handle)
      continue
    }
    for (const r of [identity.row, ...identity.facets, ...identity.tenantRoots])
      principalTables.add(r.table)
    if (p === owner) continue
    for (const r of [identity.row, ...identity.facets]) foreign.add(rowKey(r))
    if (outsider) for (const r of identity.tenantRoots) foreign.add(rowKey(r))
  }
  const parents = edges.map(e => ({
    edge: e,
    key: rowKey({ table: e.parentTable, pk: e.parentPk }),
  }))
  if (foreign.has(rowKey(row)) || parents.some(p => foreign.has(p.key)))
    return { kind: 'refused', reason: 'owner_fk_foreign' }
  const outsiderUnresolved = unresolvedOutsiders.length > 0
  // The owner's identity row, its 1:1 facets (the same principal) and its proven tenant roots.
  const own = new Set([self.row, ...self.facets, ...self.tenantRoots].map(rowKey))
  if (own.has(rowKey(row))) return { kind: 'owned', edges: [] }
  // The unresolved outsider's own identity / tenant-root row may be any non-owner principal row, this row included.
  // A non-owner principal parent may be the unresolved outsider's (rule 4 unprovable): checked BEFORE any direct
  // owner FK, so the verdict never depends on which personas happen to resolve (rule 6).
  if (outsiderUnresolved && principalTables.has(row.table)) return unproven('U1', [row.table])
  const principalParents = parents.filter(
    p => !own.has(p.key) && principalTables.has(p.edge.parentTable),
  )
  if (outsiderUnresolved && principalParents.length > 0)
    return unproven(
      'U2',
      principalParents.map(p => p.edge.parentTable),
    )
  const owning = parents.filter(p => own.has(p.key)).map(p => p.edge)
  // Every outsider is resolved past U2, so a non-owner principal parent is no unknown anchor, yet the row may be shared
  // under it: rule 3 holds only when each such parent is itself owner-anchored (its own FK-ancestor walk).
  const sharedParents = [
    ...new Map(principalParents.map(p => [p.key, p.edge] as const)).values(),
  ].map(e => ({ table: e.parentTable, pk: e.parentPk }))
  if (owning.length > 0 && sharedParents.length === 0) return { kind: 'owned', edges: owning }
  const ownRoots = new Set(self.tenantRoots.map(rowKey))
  if (!outsiderUnresolved)
    return {
      kind: 'walk',
      anchors: { own, ownRoots, foreign, outsiders: { kind: 'all_resolved' } },
      unresolvedOutsiders: [],
      edges: owning,
      sharedParents,
    }
  if (ownRoots.size === 0)
    return unproven(
      'U3',
      edges.map(e => e.parentTable),
    )
  const outsiders = { kind: 'unresolved', principalTables } as const
  return {
    kind: 'walk',
    anchors: { own, ownRoots, foreign, outsiders },
    unresolvedOutsiders: [...unresolvedOutsiders].sort(),
    edges: [],
    sharedParents: [],
  }
}

/** A located row awaiting its walk verdicts (rules 3 and 5): every input must walk to `owned`. */
interface PendingWalk {
  readonly kind: 'walk'
  /** The marker row's own walk first (when hop 1 found no owner FK), then one walk per shared principal parent. */
  readonly inputs: readonly OwnershipWalkInput[]
  /** Seals the located row only once every walk proved it `owned` (never sealed ahead of the walk verdict). */
  readonly seal: () => AdoptedRow
  readonly table: string
  readonly match: MarkerMatch
  readonly unresolvedOutsiders: readonly string[]
}

/**
 * The walked row's verdict: owned only when EVERY walk is owned (it adopts with its direct owner FK edges, if any); a
 * foreign anchor on any walk refuses `owner_fk_foreign`, else the first unproven walk refuses (a shared principal
 * parent's walk as `U7`).
 */
function walkedVerdict(pending: PendingWalk, walked: readonly OwnershipWalkOutcome[]): DbVerdict {
  const table = pending.table
  if (walked.some(w => w.kind === 'owner_fk_foreign'))
    return refused({ reason: 'owner_fk_foreign' }, table)
  for (const [at, w] of walked.entries())
    switch (w.kind) {
      case 'owned':
      case 'owner_fk_foreign':
        continue
      case 'owner_fk_unproven': {
        const blockedBy = {
          unresolvedOutsiders: pending.unresolvedOutsiders,
          tables: w.blockedTables,
        }
        const start = pending.inputs[at]!.start
        const unprovenReason = start.kind === 'principal_parent' ? 'U7' : w.unprovenReason
        return refused({ reason: w.kind, unprovenReason, blockedBy }, table)
      }
      default:
        return assertNever(w, 'OwnershipWalkOutcome')
    }
  return { kind: 'row', row: pending.seal(), match: pending.match }
}

/** One located row of a request: its hop-1 verdict (or pending walk) and its own declared FK edges (rule 2). */
interface Hit<V> {
  readonly ref: DbRowRef
  readonly edges: readonly PlantedFkEdge[]
  readonly verdict: V
}

/**
 * A request's verdict over its located hits: none is absent, one is its own verdict, several narrow (rule 2) only when
 * EVERY hit is an owned row and one hit FK-dominates the rest (the ONE hit every other hit reaches through declared FK
 * edges among the hits' own cells, `fkDominantRoot`), else when the owner's host-`2xx` readback shows the marker on
 * exactly one hit (`narrowByOwnerReadback`); any other multi-hit set refuses `row_ambiguous`.
 */
async function requestVerdict(
  hits: readonly Hit<DbVerdict>[],
  wire: (owned: readonly Hit<DbVerdict>[]) => Promise<Hit<DbVerdict> | null>,
): Promise<DbVerdict> {
  const [only, ...more] = hits
  if (only === undefined) return ABSENT
  if (more.length === 0) return only.verdict
  const tables = new Set(hits.map(h => h.ref.table))
  const ambiguous = refused({ reason: 'row_ambiguous' }, tables.size === 1 ? only.ref.table : null)
  if (!hits.every(h => h.verdict.kind === 'row')) return ambiguous
  const byKey = new Map(hits.map(h => [rowKey(h.ref), h] as const))
  const parentsOf = (h: Hit<DbVerdict>): Hit<DbVerdict>[] =>
    h.edges.flatMap(e => {
      const parent = byKey.get(rowKey({ table: e.parentTable, pk: e.parentPk }))
      return parent === undefined || parent === h ? [] : [parent]
    })
  const root = fkDominantRoot(hits, parentsOf)
  if (root !== null) return root.verdict
  return (await wire(hits))?.verdict ?? ambiguous
}

/** Every request's verdict over ONE lab database (batched: one lookup read, one select read, one identity walk). */
async function adoptInDatabase(
  plant: DbPlant,
  graph: DbSchemaGraph,
  personas: readonly LabPlantPersona[],
  requests: readonly { readonly owner: LabPlantPersona; readonly plaintext: string }[],
  ownerReadback: OwnerReadbackPort,
  signal: AbortSignal,
): Promise<DbVerdict[]> {
  const tables = [...graph.tables].filter(([table]) => markerColumns(graph, table).length > 0)
  const plaintexts = requests.map(r => r.plaintext)
  const exact = await lookupRows(
    (q, s) => plant.lookupKeys(q, s),
    graph,
    tables,
    plaintexts,
    signal,
  )
  // Rule 2 fallback: only a marker no row of this database holds whole is looked up by containment.
  const unheld = plaintexts.flatMap((_, i) => (exact[i]!.length === 0 ? [i] : []))
  const contained = await lookupRows(
    (q, s) => plant.lookupContainingKeys(q, s),
    graph,
    tables,
    unheld.map(i => plaintexts[i]!),
    signal,
  )
  const matchOf = (i: number): MarkerMatch => (unheld.includes(i) ? 'embedded_token' : 'whole_cell')
  const targets = requests.flatMap((_, i) => {
    const at = unheld.indexOf(i)
    return (at === -1 ? exact[i]! : contained[at]!).map(ref => ({ i, ref }))
  })
  const selects = targets.map(({ ref: r }) => {
    const t = graph.tables.get(r.table)!
    const columns = [
      ...new Set([...markerColumns(graph, r.table), ...t.foreignKeys.map(f => f.column)]),
    ] as [string, ...string[]]
    return { table: r.table, keyColumn: singlePkOf(graph, r.table)!, key: r.pk, columns }
  })
  const rows = selects.length === 0 ? [] : await plant.selectRows(selects, signal)
  const resolved =
    targets.length === 0 ? [] : await resolveIdentities(plant, graph, personas, signal)
  const identities = new Map(personas.map((p, i) => [p, resolved[i]!] as const))
  const staged = targets.map(({ i, ref }, at): Hit<DbVerdict | PendingWalk> => {
    const req = requests[i]!
    const hit = (verdict: DbVerdict | PendingWalk, edges: readonly PlantedFkEdge[] = []) => ({
      ref,
      edges,
      verdict,
    })
    const sel = selects[at]!
    const out = rows[at]
    if (out === undefined || out.kind === 'refused')
      throw new Error(`seed adoption: ${ref.table} select refused`)
    if (out.rows.length !== 1) return hit(refused({ reason: 'row_ambiguous' }, ref.table))
    const cells = new Map(sel.columns.map((c, k) => [c, out.rows[0]![k] ?? null] as const))
    const t = graph.tables.get(ref.table)!
    const match = matchOf(i)
    // One row holding the marker in several columns adopts the first by name (rule 2: the row, not the cell, is owned).
    const [markerCol] = markerColumns(graph, ref.table)
      .filter(c => cellHolds(cells.get(c), req.plaintext, match))
      .sort()
    if (markerCol === undefined) return hit(ABSENT)
    const edges = fkEdgesOf(graph, t, cells)
    const owned = ownership(ref, edges, req.owner, identities)
    const pkCol = singlePkOf(graph, ref.table)!
    // Sealed only after the host proved ownership (hop-1 owner FK edges, or every owner-FK walk `owned`).
    const custody = (fkParents: readonly PlantedFkEdge[]): AdoptedRow => {
      const base = { table: ref.table, pkCol, markerCol, pk: ref.pk, fkParents: [...fkParents] }
      return sealPlantedRow(req.plaintext, { ...base, ownerFkWalk: 'owned' })
    }
    switch (owned.kind) {
      case 'refused':
        return hit(refused(owned, ref.table), edges)
      case 'owned':
        return hit({ kind: 'row', row: custody(owned.edges), match }, edges)
      case 'walk': {
        const { unresolvedOutsiders, anchors } = owned
        const starts: WalkStart[] = [
          ...(owned.edges.length === 0 ? [{ kind: 'marker_row', cells } as const] : []),
          ...owned.sharedParents.map(parent => ({ kind: 'principal_parent', parent }) as const),
        ]
        const inputs = starts.map(start => ({ row: ref, start, anchors }))
        const seal = () => custody(owned.edges)
        const pendingWalk = { inputs, seal, table: ref.table, match, unresolvedOutsiders }
        return hit({ kind: 'walk', ...pendingWalk }, edges)
      }
      default:
        return assertNever(owned, 'Ownership')
    }
  })
  const pending = staged.flatMap(s => (s.verdict.kind === 'walk' ? [s.verdict] : []))
  const inputs = pending.flatMap(p => p.inputs)
  const walked = inputs.length === 0 ? [] : await walkOwnership(plant, graph, inputs, signal)
  const walkedOf = (p: PendingWalk): OwnershipWalkOutcome[] =>
    p.inputs.map(i => walked[inputs.indexOf(i)]!)
  const hits = staged.map((s): Hit<DbVerdict> => ({
    ...s,
    verdict: s.verdict.kind === 'walk' ? walkedVerdict(s.verdict, walkedOf(s.verdict)) : s.verdict,
  }))
  const verdicts: DbVerdict[] = []
  for (const [i, { owner, plaintext }] of requests.entries()) {
    const wire = (owned: readonly Hit<DbVerdict>[]) =>
      narrowByOwnerReadback(ownerReadback, { persona: owner.handle, plaintext }, owned, signal)
    verdicts.push(
      await requestVerdict(
        hits.filter((_h, at) => targets[at]!.i === i),
        wire,
      ),
    )
  }
  return verdicts
}

/**
 * How completely the lab's databases were checked: every one, every discovered one but isolated sidecars (absence
 * unproven), or some never even enumerated (`discovery_gap`: neither uniqueness nor absence is provable).
 */
type LabCoverage =
  | { readonly kind: 'complete' }
  | { readonly kind: 'sidecars_isolated' }
  | { readonly kind: 'discovery_gap' }

/**
 * The request's settled row across every reachable database: exactly one database may locate the marker at all. An
 * isolated sidecar never contributes a row; it only leaves an absence unproven (`database_unverified`). Under a
 * discovery gap only a refusal a checked database already decided stands, everything else refuses `database_unverified`.
 */
function settle(
  persona: string,
  verdicts: readonly DbVerdict[],
  coverage: LabCoverage,
): LabSeedAdoptionRow {
  const located = verdicts.filter(
    (v): v is Exclude<DbVerdict, { kind: 'absent' }> => v.kind !== 'absent',
  )
  const refuse = (refusal: Refusal, table: string | null): LabSeedAdoptionRow => ({
    persona,
    status: 'refused',
    ...refusal,
    table,
  })
  const [only] = located
  if (only === undefined)
    return refuse(
      { reason: coverage.kind === 'complete' ? 'row_absent' : 'database_unverified' },
      null,
    )
  const tables = new Set(located.map(v => (v.kind === 'row' ? v.row.table : v.table)))
  if (located.length > 1)
    return refuse({ reason: 'row_ambiguous' }, tables.size === 1 ? [...tables][0]! : null)
  switch (only.kind) {
    case 'refused': {
      const { kind: _kind, table, ...refusal } = only
      return refuse(refusal, table)
    }
    case 'row': {
      if (coverage.kind === 'discovery_gap')
        return refuse({ reason: 'database_unverified' }, only.row.table)
      const { table, pkCol, markerCol, pk } = only.row
      return { persona, status: 'adopted', table, pkCol, markerCol, pk, markerMatch: only.match }
    }
    default:
      return assertNever(only, 'DbVerdict')
  }
}

/** One unreachable candidate database isolated from adoption (telemetry: never a verdict input beyond absence). */
export interface DatabaseReachabilityWarning {
  readonly databaseId: string
  readonly reason: string
}

/**
 * Sidecar isolation: splits candidate databases into the reachable ones (verified as usual) and the unreachable ones
 * (`unreachable`: database id -> why it was never checked), each skipped with an explicit warning. A skipped database
 * is never read, so no row of it can be adopted; callers keep it as an unproven-absence veto (`settle`).
 */
export function partitionReachableDatabases<T extends { readonly id: string }>(
  databases: readonly T[],
  unreachable: ReadonlyMap<string, string>,
): { readonly reachable: readonly T[]; readonly skipped: readonly DatabaseReachabilityWarning[] } {
  const reachable: T[] = []
  const skipped: DatabaseReachabilityWarning[] = []
  for (const db of databases) {
    const reason = unreachable.get(db.id)
    if (reason === undefined) reachable.push(db)
    else skipped.push({ databaseId: db.id, reason })
  }
  return { reachable, skipped }
}

interface CandidateDatabase {
  readonly id: string
  readonly plant: DbPlant
  readonly graph: DbSchemaGraph | null
}

/**
 * Every connection of the lab plus (Postgres) the server's other databases, each verified by introspection; one that
 * fails introspection is isolated (`partitionReachableDatabases`, `skipped`). An enumeration gap is a discovery gap
 * appended to `discoveryGaps`.
 */
async function adoptionDatabases(
  exec: DbPlantExecutor,
  conns: readonly DbConnection[],
  discoveryGaps: string[],
  signal: AbortSignal,
): Promise<{
  readonly databases: readonly { readonly plant: DbPlant; readonly graph: DbSchemaGraph }[]
  readonly skipped: readonly DatabaseReachabilityWarning[]
}> {
  const all: DbConnection[] = [...conns]
  for (const conn of conns) {
    if (conn.engine !== 'postgres') continue
    try {
      const others = await listOtherPostgresDatabases({ ...conn, engine: 'postgres' }, exec, signal)
      for (const database of others)
        // psql reads a `--dbname` holding `=` or a URI scheme as a connection string: never checked, so recorded.
        if (database.includes('=') || database.includes('://'))
          discoveryGaps.push(`postgres@${conn.container}: database name ${database} is not plain`)
        else all.push({ ...conn, database })
    } catch (err) {
      signal.throwIfAborted()
      discoveryGaps.push(`postgres@${conn.container} databases: ${(err as Error).message}`)
    }
  }
  const candidates: CandidateDatabase[] = []
  const failed = new Map<string, string>()
  for (const conn of all) {
    const plant = createDbPlant(conn, exec)
    const where = conn.engine === 'sqlite' ? conn.file : conn.database
    const id = `${conn.engine}@${conn.container}:${where}`
    try {
      candidates.push({ id, plant, graph: await plant.introspect(signal) })
    } catch (err) {
      signal.throwIfAborted()
      candidates.push({ id, plant, graph: null })
      failed.set(id, (err as Error).message)
    }
  }
  const { reachable, skipped } = partitionReachableDatabases(candidates, failed)
  const databases = reachable.flatMap(({ plant, graph }) =>
    graph !== null && graph.tables.size > 0 ? [{ plant, graph }] : [],
  )
  return { databases, skipped }
}

/** Attest every operator adoption request against the live lab DB(s) (module doc); never writes a row. */
export async function runLabSeedAdoption(
  input: LabSeedAdoptionInput,
): Promise<LabSeedAdoptionOutcome> {
  const { exec, personas, requests, signal } = input
  const found = await labDbConnections(exec, input.scope, signal)
  switch (found.kind) {
    case 'skipped':
      return found
    case 'connections':
      break
    default:
      return assertNever(found, 'LabDbConnections')
  }
  const isHostMarker = (s: string): boolean =>
    // @syntactic-regex: host-minted canary marker grammar (shared HOST_MARKER_RE)
    HOST_MARKER_RE.test(s)
  const byHandle = new Map(personas.map(p => [p.handle, p] as const))
  const admitted = requests.flatMap(r => {
    const owner = byHandle.get(r.persona)
    return owner !== undefined && isHostMarker(r.plaintext)
      ? [{ owner, plaintext: r.plaintext }]
      : []
  })
  const { databases, skipped } = await adoptionDatabases(
    exec,
    found.conns,
    found.unreachable,
    signal,
  )
  const coverage: LabCoverage =
    found.unreachable.length > 0
      ? { kind: 'discovery_gap' }
      : skipped.length > 0
        ? { kind: 'sidecars_isolated' }
        : { kind: 'complete' }
  for (const w of skipped) found.unreachable.push(`${w.databaseId}: ${w.reason}`)
  const perDb: DbVerdict[][] = []
  for (const db of databases)
    perDb.push(
      await adoptInDatabase(db.plant, db.graph, personas, admitted, input.ownerReadback, signal),
    )
  const adoptedRowsByPersona = new Map<string, PersonaPlantedRow[]>()
  const rows = requests.map((r): LabSeedAdoptionRow => {
    if (!byHandle.has(r.persona))
      return { persona: r.persona, status: 'refused', reason: 'persona_unknown', table: null }
    if (!isHostMarker(r.plaintext)) {
      const reason = 'marker_not_host_grammar'
      return { persona: r.persona, status: 'refused', reason, table: null }
    }
    const at = admitted.findIndex(a => a.owner.handle === r.persona && a.plaintext === r.plaintext)
    const verdicts = perDb.map(v => v[at]!)
    const settled = settle(r.persona, verdicts, coverage)
    const row = verdicts.find(v => v.kind === 'row')
    const prior: PersonaPlantedRow[] = adoptedRowsByPersona.get(r.persona) ?? []
    // Custody closure: one marker, one handle per owner (a repeated request never doubles it into an orphan pair).
    if (
      settled.status === 'adopted' &&
      row?.kind === 'row' &&
      !prior.some(p => p.plaintext === r.plaintext)
    )
      adoptedRowsByPersona.set(r.persona, [...prior, row.row])
    return settled
  })
  return { kind: 'adopted', rows, adoptedRowsByPersona, unreachable: found.unreachable }
}
