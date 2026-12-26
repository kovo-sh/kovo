/**
 * DJ-DBDIFF S2: the host's keyed DB row snapshot reader (`layer: runtime`), the one producer of the row captures the
 * prove host signs into `HostDbRowSnapshotFact`s around a probe (`prove-db-row-bracket.ts`, `prove-db-read-bracket.ts`).
 *
 * One capture reads every target row by its catalog primary key through `DbPlant.selectRows` (all catalog columns,
 * each typed by the engine catalog's `DbValueClass`, never by a column name), sorted by `(table, pk)` and column. A
 * keyed row the read finds no match for is `absent` (a deleted row); a key matching several rows is refused.
 * AUDIT20 PR3: a composite primary key is read by its canonical `compositeRowPk` (`keyedRowSelect`), never refused as
 * unkeyable, and every table the capture's claims span but the read could not cover rides `omittedTables`.
 * DJ-DB-OWNERSHIP-PLANE S2: every capture resolves the live owner plane first (`resolveLiveRowOwnership`: every round
 * persona's identity, owners and outsiders alike) and each present row's owner custody is classified LIVE against it
 * (`classifyRowWithFrontier`): `owned`, `owner_fk_foreign`, `owner_fk_unproven`, `owner_identity_unresolved`, or
 * `no_owner_fk` when the catalog declares no FK into or out of the row's table (a shared / public row). The rows' grant
 * frontier rides the capture as `links` (inbound FK rows, FK ancestors, party identity rows; never a bracket row), the
 * capture digest covers both, and the read names the plane's `ownershipDigest` (the bracket's TOCTOU pin).
 * Every read of one capture rides ONE `REPEATABLE READ READ ONLY` transaction (`DbPlant.readSnapshot`), so a concurrent
 * write is seen by all of its reads or by none.
 * The canary locate over the same databases lives in `db-row-canary-locate.ts` (`CanaryLocation`).
 * Every read / walk error fails closed to a row-free `truncated` / `refused` capture; a partial read is never
 * `complete`, and no row or column count cuts one.
 */
import type {
  DbFkEdge,
  DbOmittedTable,
  DbRowObservation,
  DbSnapshotCapture,
  RowOwnerCustody,
} from '../../host-db-snapshot-log.ts'
import { createHash } from 'node:crypto'
import type { DbPlant, DbSchemaGraph } from './db-plant.ts'
import type { DrainScope } from './db-plant-read-session.ts'
import { unreadableTablesOf, walkableFksOf } from './db-plant-reads.ts'
import type { LabPlantPersona } from './lab-db-plant-startup.ts'
import { classifyLocated, type Located } from './lab-db-row-frontier-batch.ts'
import { keyedRowSelect, readRowKey, type ObservedRowTarget } from './lab-db-row-frontier.ts'
import {
  observeRow,
  resolveLiveRowOwnership,
  type AmbiguousCause,
  type LiveOwnershipProof,
  type LiveOwnershipResolution,
} from './lab-db-row-ownership.ts'
import type { DbScopeDigest } from './db-row-digest-stream.ts'

/** One keyed row the host snapshots, with the host persona its sealed custody names as owner (`null`: none / several). */
export interface DbRowTarget {
  readonly table: string
  readonly pk: string
  readonly owner: { readonly principal: string; readonly tenant: string } | null
}

/** The round's personas (owners AND outsiders) whose live identities the capture resolves custody against. */
export interface DbSnapshotOwnershipContext {
  readonly personas: readonly LabPlantPersona[]
}

/**
 * A later read of one bracket: `lastPresent` holds each keyed row as the latest earlier read that found it present saw
 * it, so a row gone by this read keeps its surviving grant frontier (`classifyDepartedFrontier`, read live).
 */
export interface DbBracketReadContext extends DbSnapshotOwnershipContext {
  readonly lastPresent: readonly DbRowObservation[]
}

/** What a keyed capture is read under: a lone read, or a later read of a bracket. */
export type DbReadContext = DbSnapshotOwnershipContext | DbBracketReadContext

/**
 * A capture's rows as read (`complete`: every keyed row, sorted, plus their grant frontier `links`), or why none ride.
 * The prove host (verify layer) seals a `complete` read into the kernel's `DbSnapshotCapture` (row count + digest).
 */
export type DbRowRead =
  | {
      readonly kind: 'complete'
      readonly rows: readonly DbRowObservation[]
      readonly links: readonly DbRowObservation[]
      /** The tables the read's claims span but it could not cover (sealed host-signed; `[]`: none). */
      readonly omittedTables: readonly DbOmittedTable[]
      /** The captured tables' declared FK edges (`catalogFkEdgesOf`); `[]`: none, or a read that walks no frontier. */
      readonly fkEdges: readonly DbFkEdge[]
    }
  | Exclude<DbSnapshotCapture, { readonly kind: 'complete' }>

/**
 * One capture: the catalog digest, table scope and live ownership digest it was read under (`''`: no plane resolved),
 * its read, and each `owned` row's live ownership proof (`rowKey` -> `LiveOwnershipProof`: the walked lineage the host's
 * row-bound custody premise is minted from).
 */
export interface DbSnapshotReadOutcome {
  readonly catalogDigest: string
  readonly tables: readonly string[]
  readonly ownershipDigest: string
  readonly capture: DbRowRead
  readonly ownerProofs: ReadonlyMap<string, LiveOwnershipProof>
  /** Handles of the round personas the live plane resolved no identity row for (an actor among them never arms). */
  readonly unresolvedParties: readonly string[]
}

/**
 * How many of one row's cells may hold a canary for the row to be named: `one` (a read bracket: exactly one cell), or
 * `any_in_one_row` (a write bracket or the owner-create span: ONE fresh row may carry its canary in several cells, e.g.
 * a title and a body). Several rows refuse under either; the kernel re-judges the row.
 */
export type CanaryCellPolicy = 'one' | 'any_in_one_row'

/** Where one host canary sits: the ONE keyed row holding it and its lab database, or why no single row can be named. */
export type CanaryLocation =
  | {
      readonly kind: 'row'
      readonly table: string
      readonly pk: string
      readonly plantIndex: number
    }
  | { readonly kind: 'refused'; readonly reason: 'row_absent' | 'row_unkeyed' }
  /** Several rows / cells / databases hold it: `cause` types why (still refused, never narrowed by the cause). */
  | { readonly kind: 'refused'; readonly reason: 'row_ambiguous'; readonly cause: AmbiguousCause }
  /** No verified database could answer: `detail` names why (the failed candidates, discovery or read error). */
  | { readonly kind: 'refused'; readonly reason: 'database_unverified'; readonly detail: string }

/** One canary to locate: its owner persona handle and its host plaintext. */
export interface DbCanary {
  readonly owner: string
  readonly plaintext: string
}

/** The owner-create span's post-create canary: plus the create's host-attested response keys (`created_wire_key`). */
export interface DbCreatePostCanary extends DbCanary {
  readonly createdWireKeys: readonly string[]
}

/** Which lab database a keyed read rides: the ONE whose catalog holds its tables, or the one a locate resolved. */
export type DbPlantChoice =
  | { readonly kind: 'by_tables' }
  | { readonly kind: 'pinned'; readonly plantIndex: number }

/** A read that names no row: why (a skipped / unreadable database, a ceiling breach, an abort). */
export type DbLocateFailure = Exclude<DbRowRead, { readonly kind: 'complete' }>

/** Where the ONE row a request's keys address sits across every lab database (`locateAddressedRow`). */
export type AddressedRowLocation =
  | { readonly kind: 'row'; readonly plantIndex: number; readonly row: DbRowObservation }
  | { readonly kind: 'absent' }
  | { readonly kind: 'ambiguous'; readonly cause: 'multiple_rows' | 'multiple_databases' }
  | DbLocateFailure

/** The keys of one table's rows a persona's live anchors reach through declared FKs (`locateOwnedRowKeys`). */
export type OwnedRowKeys =
  | { readonly kind: 'complete'; readonly pks: readonly string[] }
  | DbLocateFailure

/** One whole-scope read of every lab database holding a table, by plant index (`complete`: every one read whole). */
export type DbScopeRead =
  | { readonly kind: 'complete'; readonly byPlant: ReadonlyMap<number, DbSnapshotReadOutcome> }
  | DbLocateFailure

/**
 * The run's lab DB row snapshot reader as the prove host consumes it (`ProveDbSnapshotPort`). `bound`: `capture` and
 * `locate` never throw (a failed read is a `refused` / `truncated` read, a refused location). `unavailable`: no lab DB.
 */
export type DbSnapshotPort =
  | {
      readonly kind: 'bound'
      readonly capture: (
        targets: readonly DbRowTarget[],
        ownership: DbReadContext,
        signal: AbortSignal,
      ) => Promise<DbSnapshotReadOutcome>
      readonly locate: (
        canaries: readonly DbCanary[],
        ownership: DbSnapshotOwnershipContext,
        signal: AbortSignal,
        cells: CanaryCellPolicy,
      ) => Promise<readonly CanaryLocation[]>
      /** KU-3: one whole-scope read of every lab database holding a table (`captureDbScopeSnapshot` each). */
      readonly captureScope: (signal: AbortSignal) => Promise<DbScopeRead>
      /** P40: every row of EVERY verified lab database as one host-only digest (`db-row-digest-stream.ts`). */
      readonly digestScope: (signal: AbortSignal) => Promise<DbScopeDigest>
      /** Ends the port's read sessions in scope, settling once their clients are gone: before its DBs are reset or removed. */
      readonly drainSessions: (scope: DrainScope) => Promise<void>
      /** D3: the ONE row keyed by any of `pks`, over every table of every lab database (key-scoped, no row ceiling). */
      readonly locateAddressedRows: (
        pks: readonly string[],
        signal: AbortSignal,
      ) => Promise<AddressedRowLocation>
      /** D3: every row of every lab database, host-side only: never sealed whole, so no row ceiling applies. */
      readonly scanGrantRows: (plantIndex: number, signal: AbortSignal) => Promise<DbRowRead>
      /** The rows of `table` the persona `owner` may live-own: candidates only, each re-proved by a `capture`. */
      readonly locateOwnedRows: (
        at: { readonly table: string; readonly owner: string; readonly plant: DbPlantChoice },
        ownership: DbSnapshotOwnershipContext,
        signal: AbortSignal,
      ) => Promise<OwnedRowKeys>
      /** Settles the run's catalog discovery under the caller's own signal, before any per-read bound starts. */
      readonly discover: (signal: AbortSignal) => Promise<DbDiscovery>
      /**
       * `capture` on the ONE database a locate named (`plantIndex`). A target whose table only another verified database
       * holds is a row of that database, so it is not read here; a table no database holds still refuses.
       */
      readonly capturePlant: (
        plantIndex: number,
        targets: readonly DbRowTarget[],
        ownership: DbReadContext,
        signal: AbortSignal,
      ) => Promise<DbSnapshotReadOutcome>
      /** DB-BINDING S2: the owner-create span's pre-create read of every lab database (`captureCreatePreSnapshot`). */
      readonly captureCreatePre: (
        canary: DbCanary,
        ownership: DbSnapshotOwnershipContext,
        signal: AbortSignal,
      ) => Promise<DbCreatePreRead>
      /** DB-BINDING S2: the owner-create span's post-create read of the lab databases (`captureCreatePostSnapshot`). */
      readonly captureCreatePost: (
        canary: DbCreatePostCanary,
        ownership: DbSnapshotOwnershipContext,
        signal: AbortSignal,
      ) => Promise<DbCreatePostRead>
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex')
const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** SHA-256 of the catalog slice of `tables`: each column's declared type and value class, the primary key, the FKs. */
function catalogDigestOf(graph: DbSchemaGraph, tables: readonly string[]): string {
  const slice = tables.map(table => {
    const t = graph.tables.get(table)
    if (t === undefined) return [table, null]
    const columns = [...t.columns]
      .sort(([a], [b]) => byText(a, b))
      .map(([name, c]) => [name, c.declaredType, c.valueClass])
    return [table, graph.engine, columns, t.primaryKey, t.foreignKeys]
  })
  return sha256(JSON.stringify(slice))
}

/**
 * The declared FK edges `tables` reach upward, sorted and distinct: single-column FKs naming the single primary key of
 * a table of the graph. A composite FK is never flattened into one (its other components would go unsigned).
 */
function catalogFkEdgesOf(graph: DbSchemaGraph, tables: readonly string[]): DbFkEdge[] {
  const edges = new Map<string, DbFkEdge>()
  const reached = new Set(tables)
  // A `Set` iterates the members added while it is walked: one pass is the whole upward closure (cycles included).
  for (const table of reached) {
    const schema = graph.tables.get(table)
    if (schema === undefined) continue
    for (const fk of walkableFksOf(graph, schema)) {
      if (fk.columns.length !== 1) continue
      const edge = { table, column: fk.key.column, refTable: fk.refTable }
      edges.set(JSON.stringify([edge.table, edge.column, edge.refTable]), edge)
      reached.add(fk.refTable)
    }
  }
  return [...edges.entries()].sort(([a], [b]) => byText(a, b)).map(([, e]) => e)
}

type Read =
  | { readonly kind: 'located'; readonly rows: readonly Located[] }
  | { readonly kind: 'failed'; readonly capture: DbRowRead }

const refused = (reason: string): Read => ({ kind: 'failed', capture: { kind: 'refused', reason } })
const truncated = (cause: Extract<DbSnapshotCapture, { kind: 'truncated' }>['cause']): Read => ({
  kind: 'failed',
  capture: { kind: 'truncated', cause },
})

/** Every keyed target row read whole (or the first refusal / ceiling breach). */
async function readTargets(
  plant: DbPlant,
  graph: DbSchemaGraph,
  targets: readonly (DbRowTarget | ObservedRowTarget)[],
  signal: AbortSignal,
): Promise<Read> {
  type Spec = { target: DbRowTarget | ObservedRowTarget; columns: [string, ...string[]] }
  const specs: (Spec & Extract<ReturnType<typeof keyedRowSelect>, { kind: 'select' }>)[] = []
  for (const target of targets) {
    const t = graph.tables.get(target.table)
    if (t === undefined) return refused(`table_unknown:${target.table}`)
    const keyed = keyedRowSelect(graph, target.table, target.pk)
    if (keyed.kind === 'refused') return refused(`${keyed.reason}:${target.table}`)
    const [first, ...rest] = [...t.columns.keys()].sort(byText)
    if (first === undefined) return refused(`no_columns:${target.table}`)
    specs.push({ ...keyed, target, columns: [first, ...rest] })
  }
  const reqs = specs.map(s => ({
    table: s.target.table,
    key: s.key,
    columns: s.columns,
  }))
  const outcomes = await plant.selectRows(reqs, signal)
  if (outcomes.length !== specs.length) return truncated('count_mismatch')
  const located: Located[] = []
  for (const [i, s] of specs.entries()) {
    const out = outcomes[i]!
    if (out.kind === 'refused') return refused(`${out.reason}:${s.target.table}`)
    const { rows } = out
    if (rows.length > 1) return refused(`key_not_unique:${s.target.table}`)
    const values = rows[0] ?? null
    if (values !== null && values.length !== s.columns.length) return truncated('count_mismatch')
    located.push({ target: s.target, columns: s.columns, values })
  }
  return { kind: 'located', rows: located }
}

/** The sorted, catalog-typed row observations of the located targets. */
function observationsOf(
  graph: DbSchemaGraph,
  located: readonly Located[],
  custody: readonly (RowOwnerCustody | null)[],
): DbRowObservation[] {
  const rows = located.map((l, at): DbRowObservation => {
    const base = { table: l.target.table, pk: l.target.pk }
    if (l.values === null)
      return { ...base, presence: 'absent', owner: { kind: 'no_owner_fk' }, cells: [] }
    const schema = graph.tables.get(l.target.table)!
    return observeRow(schema, base, l.columns, l.values, custody[at]!)
  })
  return rows.sort((a, b) => byText(a.table, b.table) || byText(a.pk, b.pk))
}

/** Distinct targets in `(table, pk)` order: one read per key (a repeated key never reads twice). */
function distinctTargets(targets: readonly DbRowTarget[]): DbRowTarget[] {
  const byKey = new Map<string, DbRowTarget>()
  for (const t of targets) byKey.set(JSON.stringify([t.table, t.pk]), t)
  return [...byKey.values()].sort((a, b) => byText(a.table, b.table) || byText(a.pk, b.pk))
}

/** `targets`, each with the row its bracket last read present (`DbBracketReadContext`). */
function observedTargets(
  targets: readonly DbRowTarget[],
  context: DbReadContext,
): readonly (DbRowTarget | ObservedRowTarget)[] {
  if (!('lastPresent' in context)) return targets
  const seen = new Map(context.lastPresent.map(r => [JSON.stringify([r.table, r.pk]), r] as const))
  return targets.map(t => {
    const lastPresent = seen.get(JSON.stringify([t.table, t.pk]))
    return lastPresent === undefined ? t : { ...t, lastPresent }
  })
}

/**
 * Capture one keyed snapshot of `targets` (module doc) under `knownGraph` (the catalog the binding introspected once
 * for this plant: never re-introspected per capture). Never throws for a read or walk error (a `refused` capture
 * naming it); an aborted read is `truncated` (`read_aborted`).
 */
export async function captureDbRowSnapshot(
  plant: DbPlant,
  targets: readonly DbRowTarget[],
  ownershipContext: DbReadContext,
  signal: AbortSignal,
  knownGraph: DbSchemaGraph,
): Promise<DbSnapshotReadOutcome> {
  const keyed = observedTargets(distinctTargets(targets), ownershipContext)
  const tables = [...new Set(keyed.map(t => t.table))].sort(byText)
  const none = new Map<string, LiveOwnershipProof>()
  const outcome = (
    catalogDigest: string,
    capture: DbRowRead,
    ownershipDigest = '',
    ownerProofs: ReadonlyMap<string, LiveOwnershipProof> = none,
    unresolvedParties: readonly string[] = [],
  ): DbSnapshotReadOutcome => ({
    catalogDigest,
    tables,
    ownershipDigest,
    capture,
    ownerProofs,
    unresolvedParties,
  })
  // The owner plane, the target rows and their grant frontier are several statements: one transaction, one instant.
  const readKeyed = async (view: DbPlant): Promise<DbSnapshotReadOutcome> => {
    let resolution: LiveOwnershipResolution
    try {
      resolution = await resolveLiveRowOwnership(
        view,
        ownershipContext.personas,
        signal,
        knownGraph,
      )
    } catch (err) {
      if (signal.aborted) return outcome('', { kind: 'truncated', cause: 'read_aborted' })
      return outcome('', { kind: 'refused', reason: `ownership_unresolved: ${errText(err)}` })
    }
    const graph = resolution.graph
    const catalogDigest = catalogDigestOf(graph, tables)
    const digest = resolution.ownershipDigest
    try {
      const read = await readTargets(view, graph, keyed, signal)
      if (read.kind === 'failed') return outcome(catalogDigest, read.capture, digest)
      const located = read.rows
      const c = await classifyLocated(view, located, resolution, signal)
      const rows = observationsOf(graph, located, c.custody)
      const complete = {
        kind: 'complete',
        rows,
        links: c.links,
        omittedTables: c.omitted,
        fkEdges: catalogFkEdgesOf(graph, tables),
      } as const
      return outcome(catalogDigest, complete, digest, c.ownerProofs, resolution.unresolvedParties)
    } catch (err) {
      if (signal.aborted)
        return outcome(catalogDigest, { kind: 'truncated', cause: 'read_aborted' }, digest)
      return outcome(
        catalogDigest,
        { kind: 'refused', reason: `read_failed: ${errText(err)}` },
        digest,
      )
    }
  }
  try {
    return await plant.readSnapshot(signal, readKeyed)
  } catch (err) {
    if (signal.aborted) return outcome('', { kind: 'truncated', cause: 'read_aborted' })
    return outcome('', { kind: 'refused', reason: `snapshot_unopened: ${errText(err)}` })
  }
}

/**
 * Every row of `tables` in one snapshot, each cell typed by the engine catalog's `DbValueClass` (never a column name),
 * keyed by `readRowKey` and sorted by `(table, pk)`. A table declaring no primary key is keyed by its whole cell tuple:
 * its identical rows are one observation (a copy carries no cell the first does not). A null or repeated declared key is
 * refused. Row custody is not classified (no persona plane is read): every row is `owner_identity_unresolved`.
 * Never throws (a `refused` read naming the error; an aborted read is `truncated`).
 */
export async function readTableRows(
  plant: DbPlant,
  graph: DbSchemaGraph,
  tables: readonly string[],
  signal: AbortSignal,
): Promise<DbRowRead> {
  const unreadable = unreadableTablesOf(graph)
  if (unreadable !== null) return { kind: 'refused', reason: unreadable }
  const scans: { table: string; columns: [string, ...string[]] }[] = []
  for (const table of tables) {
    const [first, ...rest] = [...graph.tables.get(table)!.columns.keys()].sort(byText)
    if (first === undefined) return { kind: 'refused', reason: `no_columns:${table}` }
    scans.push({ table, columns: [first, ...rest] })
  }
  try {
    const outs = await plant.readSnapshot(signal, view => view.scanRows(scans, signal))
    if (outs.length !== scans.length) return { kind: 'truncated', cause: 'count_mismatch' }
    const rows: DbRowObservation[] = []
    for (const [i, scan] of scans.entries()) {
      const out = outs[i]!
      if (out.kind === 'refused') return { kind: 'refused', reason: `${out.reason}:${scan.table}` }
      const schema = graph.tables.get(scan.table)!
      for (const values of out.rows) {
        const pk = readRowKey(graph, scan.table, scan.columns, values)
        if (pk === null || values.length !== scan.columns.length)
          return { kind: 'refused', reason: `row_unkeyed:${scan.table}` }
        const ref = { table: scan.table, pk }
        rows.push(
          observeRow(schema, ref, scan.columns, values, { kind: 'owner_identity_unresolved' }),
        )
      }
    }
    rows.sort((a, b) => byText(a.table, b.table) || byText(a.pk, b.pk))
    const repeats = (r: DbRowObservation, i: number): boolean =>
      i > 0 && r.table === rows[i - 1]!.table && r.pk === rows[i - 1]!.pk
    if (rows.some((r, i) => repeats(r, i) && graph.tables.get(r.table)!.primaryKey.length !== 0))
      return { kind: 'refused', reason: 'key_not_unique' }
    const distinct = rows.filter((r, i) => !repeats(r, i))
    return { kind: 'complete', rows: distinct, links: [], omittedTables: [], fkEdges: [] }
  } catch (err) {
    if (signal.aborted) return { kind: 'truncated', cause: 'read_aborted' }
    return { kind: 'refused', reason: `read_failed: ${errText(err)}` }
  }
}

/**
 * KU-3: the whole-scope read of a credential-free create's row-insert bracket (`prove-db-insert-bracket.ts`): every row
 * of every keyed table of `graph` (`readTableRows`), composite keys included. A table declaring no primary key cannot
 * name the ONE inserted row (a second identical row shows no diff), so it is outside the scope and named in
 * `omittedTables` (`no_primary_key`), the same in every read of one catalog.
 */
export async function captureDbScopeSnapshot(
  plant: DbPlant,
  graph: DbSchemaGraph,
  signal: AbortSignal,
): Promise<DbSnapshotReadOutcome> {
  const keyedTable = (t: string): boolean => graph.tables.get(t)!.primaryKey.length !== 0
  const all = [...graph.tables.keys()].sort(byText)
  const tables = all.filter(keyedTable)
  const omittedTables = all
    .filter(t => !keyedTable(t))
    .map((table): DbOmittedTable => ({ table, reason: 'no_primary_key' }))
  const read = await readTableRows(plant, graph, tables, signal)
  return {
    catalogDigest: catalogDigestOf(graph, tables),
    tables,
    ownershipDigest: '',
    capture: read.kind === 'complete' ? { ...read, omittedTables } : read,
    ownerProofs: new Map(),
    unresolvedParties: [],
  }
}

/**
 * DB-BINDING S2: every single-key table's primary keys (`table` -> keys), host-side only: the owner-create span diffs
 * two of them to name the rows a create inserted (never serialized into a sealed fact). `refused`: a read error or a
 * null / repeated key; `truncated`: an aborted or short read. Keys only, so no row ceiling applies (no cell is held).
 */
export type DbKeyScan =
  | { readonly kind: 'complete'; readonly keys: ReadonlyMap<string, ReadonlySet<string>> }
  | { readonly kind: 'refused'; readonly reason: string }
  | { readonly kind: 'truncated'; readonly cause: 'read_aborted' | 'count_mismatch' }

/** A row-free span read: why it named no key. */
export type DbKeyScanFailure = Exclude<DbKeyScan, { readonly kind: 'complete' }>

/** Whether the run's lab databases are discovered and introspected (kept for the run once `ready`), or why not. */
export type DbDiscovery = { readonly kind: 'ready' } | DbKeyScanFailure

/** One lab database before the create: its live owner plane and every single-key table's keys (host-side only). */
export interface PrePlantRead {
  readonly ownershipDigest: string
  readonly partyIdentityRows: readonly DbRowObservation[]
  readonly unresolvedParties: readonly string[]
  readonly keys: ReadonlyMap<string, ReadonlySet<string>>
}

/**
 * DB-BINDING S2: the owner-create span's pre-create read, taken right before the owner's create reaches the wire: the
 * proof that the create's canary sits in NO row of ANY lab database holding a table (`row_absent`), and each such
 * database's own pre read by plant index (the create's database is unknown until it lands): the live owner plane
 * (`ownershipDigest`, the party identity rows the post-create read's frontier must hold unmoved, and the unresolved
 * parties) and every single-key table's keys. A database whose own read failed is `dropped` (a create landing there has
 * no pre read, so it voids the span); `complete` holds at least one. Never a whole-DB row capture: the sealed
 * `sCreatePre` is keyed on the rows the create inserted, named only after the create lands. Never throws.
 */
export type DbCreatePreRead =
  | {
      readonly kind: 'complete'
      readonly byPlant: ReadonlyMap<number, PrePlantRead>
      readonly dropped: readonly DbKeyScanFailure[]
    }
  | DbKeyScanFailure

/**
 * DB-BINDING S2: the owner-create span's post-create read, taken the moment the owner's create lands: where the create's
 * canary sits across the SAME lab databases as its pre read (`any_in_one_row`: one fresh row may hold it in several
 * cells; rows in two databases are ambiguous) and, read in the same transaction of that row's database (`plantIndex`),
 * its table's keys and the row's key in every other single-key table (`scanCreatedRowKeys`, host-side only). Never throws.
 */
export type DbCreatePostRead =
  | {
      readonly kind: 'complete'
      readonly plantIndex: number
      readonly location: Extract<CanaryLocation, { readonly kind: 'row' }>
      readonly keys: ReadonlyMap<string, ReadonlySet<string>>
    }
  /** The canary sits in no ONE row: no key read rides (a database naming no row of its own scans none). */
  | {
      readonly kind: 'unlocated'
      readonly location: Exclude<CanaryLocation, { readonly kind: 'row' }>
    }
  | DbKeyScanFailure
