/**
 * DJ-DB-OWNERSHIP-PLANE S2: the ONE live FK ownership engine of the lab DB (`layer: runtime`), shared by seed adoption
 * (`lab-db-seed-adoption.ts`, rules 3-6 of its module doc) and the prove host's row snapshots (`db-row-snapshot.ts`).
 *   - `ownerAnchorsOf` / `ownership`: hop 1 of a located row against one owner persona's live anchors (its identity row,
 *     1:1 facets and proven tenant roots; every other persona's identity rows and outsider tenant roots are foreign;
 *     any other persona with no resolved identity row, tenant-less and same-tenant ones included, leaves the walk's
 *     `unresolved` guard);
 *   - `combineWalks`: the multi-hop walk verdicts of one row (`lab-db-seed-adoption-fk-walk.ts`), all owned or refused;
 *   - `requestVerdict`: one marker / canary over its located rows: one row is its own verdict, several narrow only to the
 *     FK-dominant root of an all-owned set (`fkDominantRoot`: a foreign copy is never dominated), else ambiguous;
 *   - `resolveLiveRowOwnership`: every persona's identity resolved LIVE (`resolveIdentities`, owners and outsiders
 *     alike), its party identity rows read whole, and a SHA-256 `ownershipDigest` over the sorted identity outcomes,
 *     the identity rows' non-temporal cells and the unresolved-party set (the bracket's TOCTOU pin: any ownership or
 *     membership move between two reads changes it);
 *   - `classifyRowWithFrontier`: one keyed row's live owner custody plus its grant frontier (`links`): every row whose
 *     declared FK points at the row or at one of its FK ancestors, the ancestors themselves and the party identity rows,
 *     bounded by `DB_ROW_SNAPSHOT_MAX_ROWS` (a breach is `truncated`, fail closed).
 * Never reads a table or column name: only the catalog's declared keys, FKs and value classes.
 */
import { createHash } from 'node:crypto'
import type { PlantedFkEdge } from '../../../domain/persona.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  DB_ROW_SNAPSHOT_MAX_CELLS_PER_ROW,
  DB_ROW_SNAPSHOT_MAX_ROWS,
} from '../../core/budgets/run-safety-budgets-lab.ts'
import type {
  DbCellObservation,
  DbRowObservation,
  RowOwnerCustody,
} from '../../host-db-snapshot-log.ts'
import type { DbPlant, DbRowRef, DbRowSelect, DbSchemaGraph, DbTableSchema } from './db-plant.ts'
import { singlePkOf } from './db-plant-reads.ts'
import {
  fkDominantRoot,
  resolveIdentities,
  type IdentityOutcome,
  type IdentitySharedCause,
} from './lab-db-plant-identity.ts'
import type { LabPlantIdentityRefusalReason, LabPlantPersona } from './lab-db-plant-startup.ts'
import {
  rowKey,
  walkOwnership,
  type OwnershipAnchors,
  type OwnershipWalkOutcome,
  type WalkStart,
  type WalkUnprovenReason,
} from './lab-db-seed-adoption-fk-walk.ts'

export type LabSeedAdoptionRefusal =
  | 'marker_not_host_grammar'
  | 'persona_unknown'
  | 'row_absent'
  | 'row_ambiguous'
  | 'row_unkeyed'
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
 *   - `unresolvedOutsiders`: handles of every other persona with no resolved identity row, same-tenant ones included
 *     (`U1`-`U5`'s unknown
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
 * `no_declared_fk_graph`, `identity_ambiguous`, `identity_shared` + its typed cause `identityShared`,
 * `identity_unresolved`) and `owner_fk_unproven` its sub-reason (`unprovenReason`, `OwnerFkUnprovenReason`).
 */
export type Refusal =
  | {
      readonly reason: Exclude<
        LabSeedAdoptionRefusal,
        'owner_identity_unresolved' | 'owner_fk_unproven'
      >
    }
  | {
      readonly reason: 'owner_identity_unresolved'
      readonly identityReason: Exclude<LabPlantIdentityRefusalReason, 'identity_shared'>
    }
  | {
      readonly reason: 'owner_identity_unresolved'
      readonly identityReason: 'identity_shared'
      /** The owner's typed `identity_shared` sub-reason (`IdentitySharedCause`). */
      readonly identityShared: IdentitySharedCause
    }
  | {
      readonly reason: 'owner_fk_unproven'
      readonly unprovenReason: OwnerFkUnprovenReason
      readonly blockedBy: OwnerFkBlockedBy
    }

/** One owner persona's live anchors (hop-1 inputs), or its own identity refusal. */
export type OwnerAnchors =
  | { readonly kind: 'refused'; readonly refusal: Refusal }
  | {
      readonly kind: 'anchors'
      /** The owner's identity row, its 1:1 facets and its proven tenant roots. */
      readonly own: ReadonlySet<string>
      readonly ownRoots: ReadonlySet<string>
      readonly foreign: ReadonlySet<string>
      /** Tables holding any resolved persona's identity row or proven tenant root (rule 5's principal tables). */
      readonly principalTables: ReadonlySet<string>
      /** Sorted handles of every other persona with no resolved identity row (same-tenant witnesses included). */
      readonly unresolvedOutsiders: readonly string[]
    }

/** Hop-1 ownership of a located row (rules 3-6 of the seed adoption module doc). */
export type Ownership =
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
const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const norm = (s: string): string => s.trim().toLowerCase()

/** The owner's live anchors among every persona's identity outcome (`identities` holds the owner too). */
export function ownerAnchorsOf(
  owner: LabPlantPersona,
  identities: ReadonlyMap<LabPlantPersona, IdentityOutcome>,
): OwnerAnchors {
  const self = identities.get(owner)
  if (self === undefined) throw new Error('row ownership: owner persona has no identity outcome')
  if (self.kind === 'refused')
    return {
      kind: 'refused',
      refusal:
        self.reason === 'identity_shared'
          ? {
              reason: 'owner_identity_unresolved',
              identityReason: self.reason,
              identityShared: self.shared,
            }
          : { reason: 'owner_identity_unresolved', identityReason: self.reason },
    }
  const foreign = new Set<string>()
  const principalTables = new Set<string>()
  // Every other persona without an identity row (same-tenant witnesses included): its link to a row is undisprovable,
  // and a resolved same-tenant persona's identity row is foreign (rule 4), so a refused one is never skipped either.
  const unresolvedOutsiders: string[] = []
  for (const [p, identity] of identities) {
    const outsider = p !== owner && (p.tenant === null || p.tenant !== owner.tenant)
    if (identity.kind !== 'row') {
      if (p !== owner) unresolvedOutsiders.push(p.handle)
      continue
    }
    for (const r of [identity.row, ...identity.facets, ...identity.tenantRoots])
      principalTables.add(r.table)
    if (p === owner) continue
    for (const r of [identity.row, ...identity.facets]) foreign.add(rowKey(r))
    if (outsider) for (const r of identity.tenantRoots) foreign.add(rowKey(r))
  }
  return {
    kind: 'anchors',
    own: new Set([self.row, ...self.facets, ...self.tenantRoots].map(rowKey)),
    ownRoots: new Set(self.tenantRoots.map(rowKey)),
    foreign,
    principalTables,
    unresolvedOutsiders: [...unresolvedOutsiders].sort(),
  }
}

/** Ownership of a located row (rules 3-6): the owning FK edges, the walk to run, or the refusal. */
export function ownership(
  row: DbRowRef,
  edges: readonly PlantedFkEdge[],
  anchors: OwnerAnchors,
): Ownership {
  if (anchors.kind === 'refused') return { kind: 'refused', ...anchors.refusal }
  const { own, ownRoots, foreign, principalTables, unresolvedOutsiders } = anchors
  const unproven = (
    unprovenReason: OwnerFkUnprovenReason,
    tables: Iterable<string>,
  ): Ownership => ({
    kind: 'refused',
    reason: 'owner_fk_unproven',
    unprovenReason,
    blockedBy: { unresolvedOutsiders, tables: sortedTables(tables) },
  })
  const parents = edges.map(e => ({
    edge: e,
    key: rowKey({ table: e.parentTable, pk: e.parentPk }),
  }))
  if (foreign.has(rowKey(row)) || parents.some(p => foreign.has(p.key)))
    return { kind: 'refused', reason: 'owner_fk_foreign' }
  const outsiderUnresolved = unresolvedOutsiders.length > 0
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
  return {
    kind: 'walk',
    anchors: { own, ownRoots, foreign, outsiders: { kind: 'unresolved', principalTables } },
    unresolvedOutsiders,
    edges: [],
    sharedParents: [],
  }
}

/** The walk starts of a `walk` hop-1 verdict: the row itself (no direct owner FK), then each shared principal parent. */
export function walkStartsOf(
  owned: Extract<Ownership, { kind: 'walk' }>,
  cells: ReadonlyMap<string, string | null>,
): WalkStart[] {
  return [
    ...(owned.edges.length === 0 ? [{ kind: 'marker_row', cells } as const] : []),
    ...owned.sharedParents.map(parent => ({ kind: 'principal_parent', parent }) as const),
  ]
}

/** One row's combined walk verdict (`combineWalks`). */
export type WalkedCustody =
  | { readonly kind: 'owned' }
  | { readonly kind: 'owner_fk_foreign' }
  | {
      readonly kind: 'owner_fk_unproven'
      readonly unprovenReason: OwnerFkUnprovenReason
      readonly blockedTables: readonly string[]
    }

/**
 * The walked row's verdict: owned only when EVERY walk is owned; a foreign anchor on any walk is `owner_fk_foreign`,
 * else the first unproven walk names it (a shared principal parent's walk as `U7`).
 */
export function combineWalks(
  starts: readonly WalkStart[],
  walked: readonly OwnershipWalkOutcome[],
): WalkedCustody {
  if (walked.some(w => w.kind === 'owner_fk_foreign')) return { kind: 'owner_fk_foreign' }
  for (const [at, w] of walked.entries())
    switch (w.kind) {
      case 'owned':
      case 'owner_fk_foreign':
        continue
      case 'owner_fk_unproven': {
        const unprovenReason = starts[at]!.kind === 'principal_parent' ? 'U7' : w.unprovenReason
        return { kind: w.kind, unprovenReason, blockedTables: w.blockedTables }
      }
      default:
        return assertNever(w, 'OwnershipWalkOutcome')
    }
  return { kind: 'owned' }
}

/**
 * The FK edges of one row (declared single-column FKs to the referenced table's own primary key) and their parent rows,
 * read from the row's own cells.
 */
export function fkEdgesOf(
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

/** One located row of a request: its verdict and its own declared FK edges. */
export interface Hit<V> {
  readonly ref: DbRowRef
  readonly edges: readonly PlantedFkEdge[]
  readonly verdict: V
}

/** What one request's located rows settle to (`requestVerdict`). */
export type RequestPick<V> =
  | { readonly kind: 'absent' }
  | { readonly kind: 'unkeyed'; readonly table: string }
  /** `table`: the one table of every located row (`null`: rows of several tables). */
  | { readonly kind: 'ambiguous'; readonly table: string | null }
  | { readonly kind: 'hit'; readonly hit: Hit<V> }

/**
 * A request's verdict over its located hits and the tables of its unkeyed rows: none is absent, one keyed hit is its own
 * verdict, one unkeyed row alone is `unkeyed`, several narrow only when EVERY located row is a keyed `owned` row and one
 * hit FK-dominates the rest (the ONE hit every other hit reaches through declared FK edges among the hits' own cells,
 * `fkDominantRoot`: a foreign copy is never owned, so it never narrows), else through `wire` (the owner's host-`2xx`
 * readback naming exactly one hit); any other multi-row set is `ambiguous`.
 */
export async function requestVerdict<V>(
  hits: readonly Hit<V>[],
  unkeyed: readonly string[],
  owned: (verdict: V) => boolean,
  wire: (owned: readonly Hit<V>[]) => Promise<Hit<V> | null>,
): Promise<RequestPick<V>> {
  const tables = new Set([...hits.map(h => h.ref.table), ...unkeyed])
  const [table] = tables
  if (table === undefined) return { kind: 'absent' }
  if (hits.length + unkeyed.length === 1)
    return hits[0] === undefined ? { kind: 'unkeyed', table } : { kind: 'hit', hit: hits[0] }
  const ambiguous = { kind: 'ambiguous', table: tables.size === 1 ? table : null } as const
  if (unkeyed.length > 0 || !hits.every(h => owned(h.verdict))) return ambiguous
  const byKey = new Map(hits.map(h => [rowKey(h.ref), h] as const))
  const parentsOf = (h: Hit<V>): Hit<V>[] =>
    h.edges.flatMap(e => {
      const parent = byKey.get(rowKey({ table: e.parentTable, pk: e.parentPk }))
      return parent === undefined || parent === h ? [] : [parent]
    })
  const root = fkDominantRoot(hits, parentsOf) ?? (await wire(hits))
  return root === null ? ambiguous : { kind: 'hit', hit: root }
}

/** Every catalog column of `table`, sorted (a whole-row read), or `null` past the per-row cell ceiling. */
export function wholeRowColumns(t: DbTableSchema): readonly [string, ...string[]] | null {
  const [first, ...rest] = [...t.columns.keys()].sort(byText)
  if (first === undefined || rest.length + 1 > DB_ROW_SNAPSHOT_MAX_CELLS_PER_ROW) return null
  return [first, ...rest]
}

/** One present row as the catalog types it (each cell's `DbValueClass`, never a column name). */
export function observeRow(
  schema: DbTableSchema,
  ref: DbRowRef,
  columns: readonly string[],
  values: readonly (string | null)[],
  owner: RowOwnerCustody,
): DbRowObservation {
  const cells = columns.map((column, i): DbCellObservation => {
    const v = values[i] ?? null
    return {
      column,
      valueClass: schema.columns.get(column)!.valueClass,
      value: v === null ? { kind: 'null' } : { kind: 'text', spelling: v },
    }
  })
  return { table: ref.table, pk: ref.pk, presence: 'present', owner, cells }
}

/** The live owner / membership plane of one lab database (`resolveLiveRowOwnership`). */
export interface LiveOwnershipResolution {
  /** SHA-256 over the sorted identity outcomes, the party identity rows' non-temporal cells and `unresolvedParties`. */
  readonly ownershipDigest: string
  /** Each persona's live anchors (by handle), or its own identity refusal. */
  readonly anchorsOf: ReadonlyMap<string, OwnerAnchors>
  /** Every resolved persona's identity row, 1:1 facets and tenant roots, read whole and sorted. */
  readonly partyIdentityRows: readonly DbRowObservation[]
  /** Sorted handles of the personas with no resolved identity row. */
  readonly unresolvedParties: readonly string[]
  /** The catalog the resolution was read under (every classification of it reads the same graph). */
  readonly graph: DbSchemaGraph
  readonly personas: readonly LabPlantPersona[]
}

/** The ceiling breach of a frontier read (`DB_ROW_SNAPSHOT_MAX_ROWS` / `_CELLS_PER_ROW`): the caller fails closed. */
export class FrontierCeilingError extends Error {
  readonly ceiling: 'row_ceiling' | 'cell_ceiling'
  constructor(ceiling: 'row_ceiling' | 'cell_ceiling') {
    super(`db row frontier ${ceiling}`)
    this.ceiling = ceiling
  }
}

/** A row key of a table with no single-column primary key: its whole cell tuple (column-sorted), never a guess. */
const tupleKey = (columns: readonly string[], values: readonly (string | null)[]): string =>
  JSON.stringify(columns.map((c, i) => [c, values[i] ?? null]))

/** One batched whole-row select per request; a refusal or count mismatch is a host breach (thrown). */
async function selectWhole(
  plant: DbPlant,
  reqs: readonly DbRowSelect[],
  signal: AbortSignal,
): Promise<(readonly (readonly (string | null)[])[])[]> {
  if (reqs.length === 0) return []
  const outcomes = await plant.selectRows(reqs, signal)
  if (outcomes.length !== reqs.length) throw new Error('row ownership: select count mismatch')
  return outcomes.map((o, i) => {
    if (o.kind === 'refused') throw new Error(`row ownership: ${reqs[i]!.table} select ${o.reason}`)
    return o.rows
  })
}

/** Canonical JSON (object keys sorted, array order kept): the digest's one encoding. */
function canonical(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  const entries = Object.entries(value).sort(([a], [b]) => byText(a, b))
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(',')}}`
}

/** An identity outcome as the digest pins it: row keys (facets and roots sorted), or the typed refusal. */
function outcomeDigestOf(o: IdentityOutcome): unknown {
  if (o.kind !== 'row') return o
  const keys = (rows: readonly DbRowRef[]) => rows.map(rowKey).sort(byText)
  return { row: rowKey(o.row), facets: keys(o.facets), roots: keys(o.tenantRoots) }
}

/**
 * Resolve every persona's identity LIVE over `plant` (module doc): owners and outsiders alike, so the hop-1 rules and
 * the walk's unresolved-outsider guard see the same parties on every read (`knownGraph`: the caller's current catalog,
 * else introspected live). Throws on a read failure (callers refuse).
 */
export async function resolveLiveRowOwnership(
  plant: DbPlant,
  personas: readonly LabPlantPersona[],
  signal: AbortSignal,
  knownGraph?: DbSchemaGraph,
): Promise<LiveOwnershipResolution> {
  const graph = knownGraph ?? (await plant.introspect(signal))
  const resolved =
    personas.length === 0 ? [] : await resolveIdentities(plant, graph, personas, signal)
  const identities = new Map(personas.map((p, i) => [p, resolved[i]!] as const))
  const anchorsOf = new Map(personas.map(p => [p.handle, ownerAnchorsOf(p, identities)] as const))
  const unresolvedParties = personas
    .filter(p => identities.get(p)!.kind !== 'row')
    .map(p => p.handle)
    .sort(byText)
  const holders = new Map<string, { ref: DbRowRef; personas: LabPlantPersona[] }>()
  for (const p of personas) {
    const o = identities.get(p)!
    if (o.kind !== 'row') continue
    for (const ref of [o.row, ...o.facets, ...o.tenantRoots]) {
      const h = holders.get(rowKey(ref)) ?? { ref, personas: [] }
      h.personas.push(p)
      holders.set(rowKey(ref), h)
    }
  }
  const held = [...holders.values()].sort((a, b) => byText(rowKey(a.ref), rowKey(b.ref)))
  const specs = held.map(h => {
    const t = graph.tables.get(h.ref.table)
    const keyColumn = singlePkOf(graph, h.ref.table)
    const columns = t === undefined ? null : wholeRowColumns(t)
    if (t === undefined || keyColumn === null || columns === null)
      throw new Error(`row ownership: identity row of ${h.ref.table} is not whole-readable`)
    return { t, req: { table: h.ref.table, keyColumn, key: h.ref.pk, columns } }
  })
  const rows = await selectWhole(
    plant,
    specs.map(s => s.req),
    signal,
  )
  const partyIdentityRows = held.flatMap((h, i): DbRowObservation[] => {
    const found = rows[i]!
    if (found.length !== 1) return []
    const tenants = new Set(h.personas.map(p => (p.tenant === null ? null : norm(p.tenant))))
    const [tenant] = tenants
    const [principal] = h.personas.map(p => norm(p.handle)).sort(byText)
    const owner: RowOwnerCustody =
      tenants.size === 1 && typeof tenant === 'string' && principal !== undefined
        ? { kind: 'owned', principal, tenant }
        : { kind: 'owner_fk_unproven', reason: 'U6' }
    return [observeRow(specs[i]!.t, h.ref, specs[i]!.req.columns, found[0]!, owner)]
  })
  const stableCells = (r: DbRowObservation) =>
    r.cells.filter(c => c.valueClass !== 'temporal').map(c => [c.column, c.value])
  const pinned = {
    parties: personas
      .map(p => [p.handle, p.tenant, outcomeDigestOf(identities.get(p)!)] as const)
      .sort(([a], [b]) => byText(a, b)),
    rows: partyIdentityRows.map(r => [r.table, r.pk, r.owner, stableCells(r)]),
    unresolved: unresolvedParties,
  }
  const ownershipDigest = createHash('sha256').update(canonical(pinned), 'utf8').digest('hex')
  return { ownershipDigest, anchorsOf, partyIdentityRows, unresolvedParties, graph, personas }
}

/** One keyed row a classification judges, with the host persona its custody names as owner (`null`: none). */
export interface OwnedRowTarget {
  readonly table: string
  readonly pk: string
  readonly owner: { readonly principal: string; readonly tenant: string } | null
}

/** A row's live custody and grant frontier, or a ceiling breach (fail closed). */
export type FrontierClassification =
  | {
      readonly kind: 'classified'
      readonly owner: RowOwnerCustody
      /** The direct owner FK parents hop 1 proved (empty: none, or the row is not `owned`). */
      readonly ownerParents: readonly DbRowRef[]
      readonly links: readonly DbRowObservation[]
    }
  | { readonly kind: 'truncated'; readonly cause: 'row_ceiling' | 'cell_ceiling' }

/** The catalog declares no FK out of `table` and none into it: no owner FK can exist (a shared / public row). */
function hasNoOwnerFk(graph: DbSchemaGraph, table: string, t: DbTableSchema): boolean {
  if (t.foreignKeys.length > 0 || t.compositeForeignKeys > 0) return false
  return ![...graph.tables.values()].some(o => o.foreignKeys.some(f => f.refTable === table))
}

/** The live owner custody of one present row from its own cells (hop 1, then every walk). */
async function custodyOf(
  plant: DbPlant,
  res: LiveOwnershipResolution,
  target: OwnedRowTarget,
  cells: ReadonlyMap<string, string | null>,
  signal: AbortSignal,
): Promise<{ readonly owner: RowOwnerCustody; readonly ownerParents: readonly DbRowRef[] }> {
  const graph = res.graph
  const t = graph.tables.get(target.table)!
  const none = { ownerParents: [] as DbRowRef[] }
  if (hasNoOwnerFk(graph, target.table, t)) return { owner: { kind: 'no_owner_fk' }, ...none }
  const claimed = target.owner
  const persona =
    claimed === null ? undefined : res.personas.find(p => norm(p.handle) === claimed.principal)
  const anchors = persona === undefined ? undefined : res.anchorsOf.get(persona.handle)
  if (claimed === null || anchors === undefined)
    return { owner: { kind: 'owner_fk_unproven', reason: 'U6' }, ...none }
  const ref = { table: target.table, pk: target.pk }
  const owned = ownership(ref, fkEdgesOf(graph, t, cells), anchors)
  const ownedBy = { kind: 'owned', principal: claimed.principal, tenant: claimed.tenant } as const
  switch (owned.kind) {
    case 'owned': {
      const ownerParents = owned.edges.map(e => ({ table: e.parentTable, pk: e.parentPk }))
      return { owner: ownedBy, ownerParents }
    }
    case 'refused':
      return {
        owner:
          owned.reason === 'owner_identity_unresolved'
            ? { kind: 'owner_identity_unresolved' }
            : owned.reason === 'owner_fk_unproven'
              ? { kind: 'owner_fk_unproven', reason: owned.unprovenReason }
              : { kind: 'owner_fk_foreign' },
        ...none,
      }
    case 'walk': {
      const starts = walkStartsOf(owned, cells)
      const inputs = starts.map(start => ({ row: ref, start, anchors: owned.anchors }))
      const verdict = combineWalks(starts, await walkOwnership(plant, graph, inputs, signal))
      if (verdict.kind === 'owner_fk_foreign') return { owner: verdict, ...none }
      if (verdict.kind === 'owner_fk_unproven')
        return { owner: { kind: verdict.kind, reason: verdict.unprovenReason }, ...none }
      const ownerParents = owned.edges.map(e => ({ table: e.parentTable, pk: e.parentPk }))
      return { owner: ownedBy, ownerParents }
    }
    default:
      return assertNever(owned, 'Ownership')
  }
}

interface FrontierRow {
  readonly key: string
  readonly row: DbRowObservation
}

/**
 * The grant frontier of the row `ref` with `cells` (module doc): its FK-ancestor closure (each read whole, cycle-safe)
 * and every row whose declared FK points at the row or one of those ancestors (one inbound hop). Frontier rows carry no
 * custody of their own (`owner_fk_unproven` `U6`): the kernel reads their cells, never a host verdict on them.
 */
async function frontierOf(
  plant: DbPlant,
  graph: DbSchemaGraph,
  ref: DbRowRef,
  columns: readonly string[],
  values: readonly (string | null)[],
  signal: AbortSignal,
): Promise<FrontierRow[]> {
  const unclassified: RowOwnerCustody = { kind: 'owner_fk_unproven', reason: 'U6' }
  const out = new Map<string, FrontierRow>()
  const visited = new Set([rowKey(ref)])
  const spaceLeft = () => {
    if (out.size > DB_ROW_SNAPSHOT_MAX_ROWS) throw new FrontierCeilingError('row_ceiling')
  }
  const whole = (table: string): readonly [string, ...string[]] => {
    const cols = wholeRowColumns(graph.tables.get(table)!)
    if (cols === null) throw new FrontierCeilingError('cell_ceiling')
    return cols
  }
  const parentsOf = (table: string, cols: readonly string[], vals: readonly (string | null)[]) =>
    fkEdgesOf(graph, graph.tables.get(table)!, new Map(cols.map((c, i) => [c, vals[i] ?? null])))
  // Ancestors: one batched read per depth.
  const chain: DbRowRef[] = [ref]
  let level = parentsOf(ref.table, columns, values).map(e => ({
    table: e.parentTable,
    pk: e.parentPk,
  }))
  while (level.length > 0) {
    const fresh = [...new Map(level.map(r => [rowKey(r), r] as const)).values()].filter(
      r => !visited.has(rowKey(r)),
    )
    for (const r of fresh) visited.add(rowKey(r))
    const reqs = fresh.map(r => ({
      table: r.table,
      keyColumn: singlePkOf(graph, r.table)!,
      key: r.pk,
      columns: whole(r.table),
    }))
    const rows = await selectWhole(plant, reqs, signal)
    level = []
    for (const [i, r] of fresh.entries()) {
      const found = rows[i]!
      if (found.length !== 1) continue
      const schema = graph.tables.get(r.table)!
      out.set(rowKey(r), {
        key: rowKey(r),
        row: observeRow(schema, r, reqs[i]!.columns, found[0]!, unclassified),
      })
      spaceLeft()
      chain.push(r)
      level.push(
        ...parentsOf(r.table, reqs[i]!.columns, found[0]!).map(e => ({
          table: e.parentTable,
          pk: e.parentPk,
        })),
      )
    }
  }
  // Inbound: every row referencing the row or an ancestor through a declared FK to its own key.
  const inbound: { readonly via: string; readonly req: DbRowSelect }[] = []
  for (const r of chain) {
    const pk = singlePkOf(graph, r.table)
    for (const [via, j] of graph.tables)
      for (const fk of j.foreignKeys.filter(f => f.refTable === r.table && f.refColumn === pk))
        inbound.push({
          via,
          req: { table: via, keyColumn: fk.column, key: r.pk, columns: whole(via) },
        })
  }
  const found = await selectWhole(
    plant,
    inbound.map(i => i.req),
    signal,
  )
  for (const [i, { via, req }] of inbound.entries()) {
    const schema = graph.tables.get(via)!
    const jPk = singlePkOf(graph, via)
    for (const vals of found[i]!) {
      const pk =
        jPk === null ? tupleKey(req.columns, vals) : (vals[req.columns.indexOf(jPk)] ?? null)
      if (pk === null) continue
      const key = rowKey({ table: via, pk })
      if (visited.has(key) || out.has(key)) continue
      out.set(key, {
        key,
        row: observeRow(schema, { table: via, pk }, req.columns, vals, unclassified),
      })
      spaceLeft()
    }
  }
  return [...out.values()]
}

/** Present same-table frontier siblings re-classified by the ONE live `custodyOf` walk against `target.owner`. */
export async function classifyFrontierSiblings(
  plant: DbPlant,
  resolution: LiveOwnershipResolution,
  target: OwnedRowTarget,
  frontier: readonly FrontierRow[],
  signal: AbortSignal,
): Promise<readonly FrontierRow[]> {
  const out: FrontierRow[] = []
  for (const f of frontier) {
    if (f.row.table !== target.table || f.row.presence !== 'present') {
      out.push(f)
      continue
    }
    const cells = new Map(
      f.row.cells.map(c => [c.column, c.value.kind === 'text' ? c.value.spelling : null]),
    )
    const { owner } = await custodyOf(plant, resolution, { ...target, pk: f.row.pk }, cells, signal)
    out.push({ key: f.key, row: { ...f.row, owner } })
  }
  return out
}

/**
 * One keyed row's live custody and grant frontier (module doc). The row is read whole by its single-column primary
 * key; a row the read does not find exactly once is `owner_fk_unproven` with no frontier. Throws on a read failure.
 */
export async function classifyRowWithFrontier(
  plant: DbPlant,
  target: OwnedRowTarget,
  resolution: LiveOwnershipResolution,
  signal: AbortSignal,
): Promise<FrontierClassification> {
  const graph = resolution.graph
  const t = graph.tables.get(target.table)
  const keyColumn = singlePkOf(graph, target.table)
  if (t === undefined || keyColumn === null)
    throw new Error(`row ownership: ${target.table} has no single-column primary key`)
  const columns = wholeRowColumns(t)
  if (columns === null) return { kind: 'truncated', cause: 'cell_ceiling' }
  const [rows] = await selectWhole(
    plant,
    [{ table: target.table, keyColumn, key: target.pk, columns }],
    signal,
  )
  if (rows!.length !== 1)
    return {
      kind: 'classified',
      owner: { kind: 'owner_fk_unproven', reason: 'U6' },
      ownerParents: [],
      links: [],
    }
  const values = rows![0]!
  const cells = new Map(columns.map((c, i) => [c, values[i] ?? null] as const))
  try {
    const custody = await custodyOf(plant, resolution, target, cells, signal)
    const ref = { table: target.table, pk: target.pk }
    const read = await frontierOf(plant, graph, ref, columns, values, signal)
    const frontier =
      custody.owner.kind === 'owned' && target.owner !== null
        ? await classifyFrontierSiblings(plant, resolution, target, read, signal)
        : read
    const links = new Map(frontier.map(f => [f.key, f.row] as const))
    // A party identity row keeps its party custody even when it is also an FK ancestor of the row.
    for (const r of resolution.partyIdentityRows)
      if (rowKey(r) !== rowKey(ref)) links.set(rowKey(r), r)
    if (links.size > DB_ROW_SNAPSHOT_MAX_ROWS) return { kind: 'truncated', cause: 'row_ceiling' }
    return { kind: 'classified', ...custody, links: [...links.values()] }
  } catch (err) {
    if (err instanceof FrontierCeilingError) return { kind: 'truncated', cause: err.ceiling }
    throw err
  }
}
