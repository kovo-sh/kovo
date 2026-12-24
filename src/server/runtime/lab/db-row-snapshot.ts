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
 * `locateDbCanaries` names the ONE row holding each host canary across every reachable database (`CanaryLocation`).
 * The cell ceiling (`DB_ROW_SNAPSHOT_MAX_CELLS_PER_ROW`), a sealed whole-scope read past `DB_ROW_SNAPSHOT_MAX_ROWS` and
 * every read / walk error fail closed to a row-free `truncated` / `refused` capture; a partial read is never `complete`.
 * A keyed capture has no row ceiling: its targets' frontier grows with their owner's rows, not with the bracket.
 */
import {
  DB_ROW_SNAPSHOT_MAX_CELLS_PER_ROW,
  DB_ROW_SNAPSHOT_MAX_ROWS,
} from '../../core/budgets/run-safety-budgets-lab.ts'
import type {
  DbOmittedTable,
  DbRowObservation,
  DbSnapshotCapture,
  RowOwnerCustody,
} from '../../host-db-snapshot-log.ts'
import { createHash } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import type { DbPlant, DbRowRef, DbSchemaGraph } from './db-plant.ts'
import { singlePkOf } from './db-plant-reads.ts'
import type { LabPlantPersona } from './lab-db-plant-startup.ts'
import { classifyLocated, type Located } from './lab-db-row-frontier-batch.ts'
import { keyedRowSelect, readRowKey } from './lab-db-row-frontier.ts'
import {
  anchoredCustodyOf,
  fkEdgesOf,
  observeRow,
  requestVerdict,
  resolveLiveRowOwnership,
  standingOf,
  type AmbiguousCause,
  type Hit,
  type HitStanding,
  type LiveOwnershipProof,
  type LiveOwnershipResolution,
  type OwnerNarrowing,
  type RequestPick,
} from './lab-db-row-ownership.ts'
import { lookupMultiColumnKeyRows, markerColumns } from './lab-db-seed-adoption-keyed.ts'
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

/** Where one host canary sits: the ONE keyed row holding it, or why no single row can be named. */
export type CanaryLocation =
  | { readonly kind: 'row'; readonly table: string; readonly pk: string }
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

/**
 * The run's lab DB row snapshot reader as the prove host consumes it (`ProveDbSnapshotPort`). `bound`: `capture` and
 * `locate` never throw (a failed read is a `refused` / `truncated` read, a refused location). `unavailable`: no lab DB.
 */
export type DbSnapshotPort =
  | {
      readonly kind: 'bound'
      readonly capture: (
        targets: readonly DbRowTarget[],
        ownership: DbSnapshotOwnershipContext,
        signal: AbortSignal,
      ) => Promise<DbSnapshotReadOutcome>
      readonly locate: (
        canaries: readonly DbCanary[],
        ownership: DbSnapshotOwnershipContext,
        signal: AbortSignal,
      ) => Promise<readonly CanaryLocation[]>
      /** KU-3: one whole-scope read of the ONE lab database (`captureDbScopeSnapshot`). */
      readonly captureScope: (signal: AbortSignal) => Promise<DbSnapshotReadOutcome>
      /** P40: every row of EVERY verified lab database as one host-only digest (`db-row-digest-stream.ts`). */
      readonly digestScope: (signal: AbortSignal) => Promise<DbScopeDigest>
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
      /** `capture` on the ONE database a post-create read located its row in (`DbCreatePostRead.plantIndex`). */
      readonly capturePlant: (
        plantIndex: number,
        targets: readonly DbRowTarget[],
        ownership: DbSnapshotOwnershipContext,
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
    const fks = t.foreignKeys.map(f => [f.column, f.refTable, f.refColumn])
    return [table, graph.engine, columns, t.primaryKey, fks]
  })
  return sha256(JSON.stringify(slice))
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
  targets: readonly DbRowTarget[],
  signal: AbortSignal,
): Promise<Read> {
  type Spec = { target: DbRowTarget; columns: [string, ...string[]] }
  const specs: (Spec & Extract<ReturnType<typeof keyedRowSelect>, { kind: 'select' }>)[] = []
  for (const target of targets) {
    const t = graph.tables.get(target.table)
    if (t === undefined) return refused(`table_unknown:${target.table}`)
    const keyed = keyedRowSelect(graph, target.table, target.pk)
    if (keyed.kind === 'refused') return refused(`${keyed.reason}:${target.table}`)
    const [first, ...rest] = [...t.columns.keys()].sort(byText)
    if (first === undefined) return refused(`no_columns:${target.table}`)
    if (rest.length + 1 > DB_ROW_SNAPSHOT_MAX_CELLS_PER_ROW) return truncated('cell_ceiling')
    specs.push({ ...keyed, target, columns: [first, ...rest] })
  }
  const reqs = specs.map(s => ({
    table: s.target.table,
    keyColumn: s.keyColumn,
    key: s.key,
    columns: s.columns,
  }))
  const outcomes = await plant.selectRows(reqs, signal)
  if (outcomes.length !== specs.length) return truncated('count_mismatch')
  const located: Located[] = []
  for (const [i, s] of specs.entries()) {
    const out = outcomes[i]!
    if (out.kind === 'refused') return refused(`${out.reason}:${s.target.table}`)
    // A composite key's first-column read returns every sibling under that column: narrowed here, never counted.
    const rows = out.rows.filter(values => s.matches(s.columns, values))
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

/**
 * Capture one keyed snapshot of `targets` (module doc) under `knownGraph` (the catalog the binding introspected once
 * for this plant: never re-introspected per capture). Never throws for a read or walk error (a `refused` capture
 * naming it); an aborted read is `truncated` (`read_aborted`).
 */
export async function captureDbRowSnapshot(
  plant: DbPlant,
  targets: readonly DbRowTarget[],
  ownershipContext: DbSnapshotOwnershipContext,
  signal: AbortSignal,
  knownGraph: DbSchemaGraph,
): Promise<DbSnapshotReadOutcome> {
  const keyed = distinctTargets(targets)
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
      if (c.kind === 'truncated')
        return outcome(catalogDigest, { kind: 'truncated', cause: c.cause }, digest)
      const rows = observationsOf(graph, located, c.custody)
      const complete = {
        kind: 'complete',
        rows,
        links: c.links,
        omittedTables: c.omitted,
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
 * KU-3: the whole-scope read of a credential-free create's row-insert bracket (`prove-db-insert-bracket.ts`): EVERY row
 * of every keyed table of `graph`, each cell typed by the engine catalog's `DbValueClass` (never a column name),
 * sorted by `(table, pk)`. AUDIT20 PR3: a composite-key table is in scope, its rows keyed by `compositeRowPk`; a table
 * declaring no primary key has no row key, so it is outside the scope and named in `omittedTables`
 * (`no_primary_key`), the same in every read of one catalog. Row custody is not classified (no persona plane is
 * read): every row is `owner_identity_unresolved`; the insert stage never reads custody. A null or repeated key is
 * refused; over `DB_ROW_SNAPSHOT_MAX_ROWS` rows or `DB_ROW_SNAPSHOT_MAX_CELLS_PER_ROW` columns the read is `truncated`.
 * `custody`: a `sealed` read rides a signed fact, so the row ceiling bounds it; a `host_only` one is reduced by its
 * caller before anything is signed, so it has none.
 * Never throws (a `refused` capture naming the read error; an aborted read is `truncated`).
 */
export async function captureDbScopeSnapshot(
  plant: DbPlant,
  graph: DbSchemaGraph,
  signal: AbortSignal,
  custody: 'sealed' | 'host_only',
): Promise<DbSnapshotReadOutcome> {
  const keyedTable = (t: string): boolean => graph.tables.get(t)!.primaryKey.length !== 0
  const tables = [...graph.tables.keys()].filter(keyedTable).sort(byText)
  const omittedTables = [...graph.tables.keys()]
    .filter(t => !keyedTable(t))
    .sort(byText)
    .map((table): DbOmittedTable => ({ table, reason: 'no_primary_key' }))
  const catalogDigest = catalogDigestOf(graph, tables)
  const outcome = (capture: DbRowRead): DbSnapshotReadOutcome => ({
    catalogDigest,
    tables,
    ownershipDigest: '',
    capture,
    ownerProofs: new Map(),
    unresolvedParties: [],
  })
  const scans: { table: string; columns: [string, ...string[]] }[] = []
  for (const table of tables) {
    const [first, ...rest] = [...graph.tables.get(table)!.columns.keys()].sort(byText)
    if (first === undefined) return outcome({ kind: 'refused', reason: `no_columns:${table}` })
    if (rest.length + 1 > DB_ROW_SNAPSHOT_MAX_CELLS_PER_ROW)
      return outcome({ kind: 'truncated', cause: 'cell_ceiling' })
    scans.push({ table, columns: [first, ...rest] })
  }
  try {
    const outs = await plant.readSnapshot(signal, view => view.scanRows(scans, signal))
    if (outs.length !== scans.length) return outcome({ kind: 'truncated', cause: 'count_mismatch' })
    const rows: DbRowObservation[] = []
    for (const [i, scan] of scans.entries()) {
      const out = outs[i]!
      if (out.kind === 'refused')
        return outcome({ kind: 'refused', reason: `${out.reason}:${scan.table}` })
      if (custody === 'sealed' && rows.length + out.rows.length > DB_ROW_SNAPSHOT_MAX_ROWS)
        return outcome({ kind: 'truncated', cause: 'row_ceiling' })
      const schema = graph.tables.get(scan.table)!
      for (const values of out.rows) {
        const pk = readRowKey(graph, scan.table, scan.columns, values)
        if (pk === null || values.length !== scan.columns.length)
          return outcome({ kind: 'refused', reason: `row_unkeyed:${scan.table}` })
        const ref = { table: scan.table, pk }
        rows.push(
          observeRow(schema, ref, scan.columns, values, { kind: 'owner_identity_unresolved' }),
        )
      }
    }
    rows.sort((a, b) => byText(a.table, b.table) || byText(a.pk, b.pk))
    if (rows.some((r, i) => i > 0 && r.table === rows[i - 1]!.table && r.pk === rows[i - 1]!.pk))
      return outcome({ kind: 'refused', reason: 'key_not_unique' })
    return outcome({ kind: 'complete', rows, links: [], omittedTables })
  } catch (err) {
    if (signal.aborted) return outcome({ kind: 'truncated', cause: 'read_aborted' })
    return outcome({ kind: 'refused', reason: `read_failed: ${errText(err)}` })
  }
}

/** The host mint grammar's canary prefix (`db-plant-insert.ts`). */
const CANARY_TOKEN_PREFIX = 'kovo_tc_'
const CANARY_HEX = '0123456789abcdef'
const CANARY_BASE64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
/** The host mint's 16-byte draw as lowercase hex (32 chars) or unpadded base64url (22 chars). */
const HEX_DRAW_CHARS = 32
const BASE64URL_DRAW_CHARS = 22
/** A uniform 16-byte draw spans many code points (the kernel's distinct-code-point floor, `uniformCanaryBits`). */
const DRAW_MIN_DISTINCT = 8

/** `body` as a host 16-byte hex draw: 32+ lowercase hex over at least 8 distinct code points. */
function isHexDraw(body: string): boolean {
  const chars = [...body]
  return (
    chars.length >= HEX_DRAW_CHARS &&
    new Set(chars).size >= DRAW_MIN_DISTINCT &&
    chars.every(c => CANARY_HEX.includes(c))
  )
}

/** `body` as a host 16-byte draw: hex, or 22+ base64url carrying a letter past `f` (a UUID's hex layout never is). */
function isHostDraw(body: string): boolean {
  if (isHexDraw(body)) return true
  const chars = [...body]
  const wide = chars.some(c => c !== '-' && c !== '_' && !CANARY_HEX.includes(c.toLowerCase()))
  return (
    wide &&
    chars.length >= BASE64URL_DRAW_CHARS &&
    new Set(chars).size >= DRAW_MIN_DISTINCT &&
    chars.every(c => CANARY_BASE64URL.includes(c))
  )
}

/**
 * The kernel token of a host canary plaintext (`db-plant-insert.ts` mint layouts): the 16-byte draw after a `kovo_tc_`
 * prefix (`raw_token` hex, `bounded_text` base64url), an `email` canary's hex local part, a bare `slug` hex draw, or a
 * legacy marker's hex tail after its last `_`; `null` when none is a whole draw (the kernel re-judges it,
 * `uniformCanaryBits`). Only a prefixed body may be base64url: an unprefixed plaintext is never read as one draw.
 */
export function canaryTokenOf(plaintext: string): string | null {
  if (plaintext.startsWith(CANARY_TOKEN_PREFIX)) {
    const body = plaintext.slice(CANARY_TOKEN_PREFIX.length)
    return isHostDraw(body) ? body : null
  }
  const at = plaintext.lastIndexOf('@')
  const body = at > 0 ? plaintext.slice(0, at) : plaintext
  if (isHexDraw(body)) return body
  const tail = plaintext.slice(plaintext.lastIndexOf('_') + 1)
  return at < 0 && isHexDraw(tail) ? tail : null
}

/** One located row's verdict for the canary's owner: its live standing (only `owned` narrows) and its holding cells. */
type CanaryHitVerdict = { readonly standing: HitStanding; readonly cellsHolding: number }

/** One single-key row a batched containment scan matched: its FK edges, marker cells and the tokens they hold. */
interface ScannedRow {
  readonly ref: DbRowRef
  readonly edges: Hit<CanaryHitVerdict>['edges']
  /** Its read cells (marker and declared FK columns): the live custody walk's start. */
  readonly cells: ReadonlyMap<string, string | null>
  readonly markers: readonly (string | null)[]
  /**
   * The scanned tokens its marker cells hold (`null`: the engine matched the row yet no token reads back in its cells,
   * so it is attributed to EVERY token: never dropped from a canary's located set).
   */
  readonly holds: ReadonlySet<string> | null
}

/**
 * One database's batched scan over every round token (`resolution`: resolved only when some token has >= 2 located rows
 * here, the one case `requestVerdict` reads a standing; a token's single row is its own verdict without the owner plane).
 */
interface PlantScan {
  readonly rows: readonly ScannedRow[]
  /** Per scanned token (by index), the tables of its composite-key rows (never keyed, so never the one row). */
  readonly unkeyed: readonly (readonly string[])[]
  readonly resolution: LiveOwnershipResolution | null
}

/**
 * Every row of one database holding any of `tokens` (containment over single-key tables, exact over the rest), in ONE
 * batched containment read plus ONE batched composite-key read for all tokens; every matched row is read in ONE batched
 * select. The live owner plane is resolved once, and only when some token has >= 2 located rows in this database
 * (`knownGraph`: the catalog the binding already introspected, reused instead of a fresh introspection).
 */
async function scanPlant(
  plant: DbPlant,
  tokens: readonly [string, ...string[]],
  ownershipContext: DbSnapshotOwnershipContext,
  signal: AbortSignal,
  knownGraph: DbSchemaGraph | undefined,
): Promise<PlantScan> {
  const graph = knownGraph ?? (await plant.introspect(signal))
  const tables = [...graph.tables.keys()].filter(t => markerColumns(graph, t).length > 0)
  const single = tables.filter(t => singlePkOf(graph, t) !== null)
  const multi = tables.filter(t => singlePkOf(graph, t) === null)
  const [found, keyed] = await Promise.all([
    single.length === 0
      ? []
      : plant.lookupContainingKeys(
          single.map(table => ({ table, columns: markerColumns(graph, table), values: tokens })),
          signal,
        ),
    multi.length === 0 ? [] : lookupMultiColumnKeyRows(plant, graph, multi, tokens, signal),
  ])
  const refs: DbRowRef[] = single.flatMap((table, i) => {
    const o = found[i]
    if (o === undefined || o.kind === 'refused') throw new Error(`canary locate: ${table} refused`)
    return o.keys.map(pk => ({ table, pk }))
  })
  const unkeyed = tokens.map((_, i) =>
    (keyed[i] ?? []).map(h => (h.kind === 'keyed' ? h.ref.table : h.table)),
  )
  if (refs.length === 0) return { rows: [], unkeyed, resolution: null }
  const specs = refs.map(ref => {
    const t = graph.tables.get(ref.table)!
    const markers = markerColumns(graph, ref.table)
    const [first, ...rest] = [...new Set([...markers, ...t.foreignKeys.map(f => f.column)])]
    if (first === undefined) throw new Error(`canary locate: ${ref.table} has no marker column`)
    const columns: [string, ...string[]] = [first, ...rest]
    return { ref, t, markers, columns, keyColumn: singlePkOf(graph, ref.table)! }
  })
  const outs = await plant.selectRows(
    specs.map(s => ({
      table: s.ref.table,
      keyColumn: s.keyColumn,
      key: s.ref.pk,
      columns: s.columns,
    })),
    signal,
  )
  const rows = specs.map((s, i): ScannedRow => {
    const out = outs[i]
    if (out === undefined || out.kind === 'refused' || out.rows.length !== 1)
      throw new Error(`canary locate: ${s.ref.table} row unreadable`)
    const cells = new Map(s.columns.map((c, k) => [c, out.rows[0]![k] ?? null] as const))
    const markers = s.markers.map(c => cells.get(c) ?? null)
    const held = tokens.filter(token => markers.some(v => (v ?? '').includes(token)))
    return {
      ref: s.ref,
      edges: fkEdgesOf(graph, s.t, cells),
      cells,
      markers,
      holds: held.length === 0 ? null : new Set(held),
    }
  })
  const located = (token: string, at: number): number =>
    rows.filter(r => r.holds === null || r.holds.has(token)).length + (unkeyed[at]?.length ?? 0)
  const contested = tokens.some(
    (token, at) =>
      rows.some(r => r.holds === null || r.holds.has(token)) && located(token, at) >= 2,
  )
  const resolution = contested
    ? await resolveLiveRowOwnership(plant, ownershipContext.personas, signal, graph)
    : null
  return { rows, unkeyed, resolution }
}

/**
 * One database's located rows holding the token scanned at `at`. When the token has >= 2 located rows here, each row is
 * judged for `canary`'s owner by the ONE live custody walk (`anchoredCustodyOf`: hop 1, then every multi-hop walk, a
 * table declaring no FK in or out a `no_owner_fk` copy); a lone row is its own verdict and is not walked.
 */
async function hitsIn(
  plant: DbPlant,
  scan: PlantScan,
  canary: DbCanary,
  token: string,
  at: number,
  signal: AbortSignal,
): Promise<{ readonly hits: Hit<CanaryHitVerdict>[]; readonly unkeyed: readonly string[] }> {
  const unkeyed = scan.unkeyed[at] ?? []
  const rows = scan.rows.filter(r => r.holds === null || r.holds.has(token))
  const resolution = scan.resolution
  const contested = rows.length + unkeyed.length >= 2
  const anchors = resolution?.anchorsOf.get(canary.owner)
  const hits: Hit<CanaryHitVerdict>[] = []
  for (const r of rows) {
    const cellsHolding = r.markers.filter(v => (v ?? '').includes(token)).length
    // No owner plane (`scanPlant` resolves it whenever a token is contested here) leaves a row `unowned`: fail closed.
    const standing: HitStanding =
      !contested || resolution === null
        ? 'unowned'
        : await anchoredCustodyOf(plant, resolution.graph, r.ref, anchors, r.cells, signal).then(
            c => (c.kind === 'owned' ? 'owned' : standingOf(c.owner)),
          )
    hits.push({ ref: r.ref, edges: r.edges, verdict: { standing, cellsHolding } })
  }
  return { hits, unkeyed }
}

/**
 * How many of one row's cells may hold a canary for the row to be named: `one` (every sibling bracket: exactly one cell),
 * or `any_in_one_row` (the owner-create span only: ONE fresh row may carry its canary in several cells, e.g. a title and
 * a body; several rows still refuse). The kernel re-judges the row either way (`attestDbOwnerCreate`).
 */
export type CanaryCellPolicy = 'one' | 'any_in_one_row'

/** A request pick as a canary location: a hit names its row only when its cells hold the canary as `cells` admits. */
function locationOf(pick: RequestPick<CanaryHitVerdict>, cells: CanaryCellPolicy): CanaryLocation {
  switch (pick.kind) {
    case 'hit': {
      const held = pick.hit.verdict.cellsHolding
      return held === 1 || (cells === 'any_in_one_row' && held > 1)
        ? { kind: 'row', table: pick.hit.ref.table, pk: pick.hit.ref.pk }
        : { kind: 'refused', reason: 'row_ambiguous', cause: 'multiple_cells' }
    }
    case 'absent':
      return { kind: 'refused', reason: 'row_absent' }
    case 'unkeyed':
      return { kind: 'refused', reason: 'row_unkeyed' }
    case 'ambiguous':
      return { kind: 'refused', reason: 'row_ambiguous', cause: pick.cause }
    default:
      return assertNever(pick, 'RequestPick')
  }
}

/** A canary location naming the database its ONE row sits in (`plantIndex`: the index into the scanned `plants`). */
export type PlantedCanaryLocation =
  | (Extract<CanaryLocation, { readonly kind: 'row' }> & { readonly plantIndex: number })
  | Exclude<CanaryLocation, { readonly kind: 'row' }>

/** {@link locateDbCanariesOnPlants} under FK dominance only (no database named): each location without `plantIndex`. */
export async function locateDbCanaries(
  plants: readonly DbPlant[],
  canaries: readonly DbCanary[],
  ownershipContext: DbSnapshotOwnershipContext,
  signal: AbortSignal,
  cells: CanaryCellPolicy,
  knownGraphs?: readonly (DbSchemaGraph | undefined)[],
): Promise<CanaryLocation[]> {
  const narrowing = { kind: 'fk_dominance_only' } as const
  const at = [ownershipContext, signal, cells, narrowing, knownGraphs] as const
  const located = await locateDbCanariesOnPlants(plants, canaries, ...at)
  return located.map(l => (l.kind === 'row' ? { kind: 'row', table: l.table, pk: l.pk } : l))
}

/**
 * Locate each canary's ONE row across every reachable database (module doc): the row holding the canary's kernel token
 * in exactly one cell, DB-wide unique, or the FK-dominant root of an all-owned set (`requestVerdict`: a foreign copy
 * refuses `row_ambiguous` with its typed `AmbiguousCause`; a `no_owner_fk` copy beside an owned row stays refused as
 * `owned_plus_no_fk_copy`, CE-12). Rows in several databases are ambiguous (`multiple_databases`).
 * Every database is scanned once for ALL tokens
 * (`scanPlant`, in parallel), so every token is still searched across every text / JSON column of every table of every
 * reachable database. `cells` (`CanaryCellPolicy`) names how many of the one row's cells may hold it; `narrowing` how
 * an all-owned set no FK dominance settles may still narrow (`OwnerNarrowing`). `knownGraphs`
 * (aligned with `plants`) are catalogs the caller already introspected on those plants.
 * Throws on a read failure (the port refuses).
 */
export async function locateDbCanariesOnPlants(
  plants: readonly DbPlant[],
  canaries: readonly DbCanary[],
  ownershipContext: DbSnapshotOwnershipContext,
  signal: AbortSignal,
  cells: CanaryCellPolicy,
  narrowing: OwnerNarrowing<CanaryHitVerdict>,
  knownGraphs?: readonly (DbSchemaGraph | undefined)[],
): Promise<PlantedCanaryLocation[]> {
  const tokenOf = canaries.map(c => canaryTokenOf(c.plaintext))
  const [first, ...rest] = new Set(tokenOf.flatMap(t => (t === null ? [] : [t])))
  const tokens: readonly string[] = first === undefined ? [] : [first, ...rest]
  const indexOf = new Map(tokens.map((t, i) => [t, i] as const))
  const scans =
    first === undefined
      ? []
      : await Promise.all(
          plants.map((p, i) =>
            scanPlant(p, [first, ...rest], ownershipContext, signal, knownGraphs?.[i]),
          ),
        )
  const out: PlantedCanaryLocation[] = []
  for (const [c, canary] of canaries.entries()) {
    const token = tokenOf[c] ?? null
    if (token === null) {
      out.push({ kind: 'refused', reason: 'row_absent' })
      continue
    }
    const at = indexOf.get(token)!
    const found = await Promise.all(
      scans.map((scan, p) => hitsIn(plants[p]!, scan, canary, token, at, signal)),
    )
    const holding = found.flatMap((d, plantIndex) =>
      d.hits.length + d.unkeyed.length > 0 ? [{ ...d, plantIndex }] : [],
    )
    if (holding.length > 1) {
      out.push({ kind: 'refused', reason: 'row_ambiguous', cause: 'multiple_databases' })
      continue
    }
    const [db] = holding
    if (db === undefined) {
      out.push({ kind: 'refused', reason: 'row_absent' })
      continue
    }
    const pick = await requestVerdict(db.hits, db.unkeyed, v => v.standing, narrowing)
    const location = locationOf(pick, cells)
    out.push(location.kind === 'row' ? { ...location, plantIndex: db.plantIndex } : location)
  }
  return out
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
 * cells; rows in two databases are ambiguous), then, on that row's database (`plantIndex`) only, its table's keys and
 * the row's key in every other single-key table (`scanCreatedRowKeys`, host-side only). Never throws.
 */
export type DbCreatePostRead =
  | {
      readonly kind: 'complete'
      readonly plantIndex: number
      readonly location: Extract<CanaryLocation, { readonly kind: 'row' }>
      readonly keys: ReadonlyMap<string, ReadonlySet<string>>
    }
  /** The canary sits in no ONE row: no key is scanned (zero wasted reads on a refused location). */
  | {
      readonly kind: 'unlocated'
      readonly location: Exclude<CanaryLocation, { readonly kind: 'row' }>
    }
  | DbKeyScanFailure
