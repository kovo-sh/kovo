/**
 * Lab DB plant host port (`layer: runtime`, sandbox-lab only): schema / FK introspection and canary planting for the
 * three SQL engines lab compose stacks ship (`postgres` via `psql`, `mysql` / `mariadb` via the client binary the
 * container ships (`db-engine/mysql-mariadb.ts`), `sqlite` via
 * the client ladder of `db-plant-sqlite-client.ts`: `sqlite3`, else `python3` / `node`, else a hardened helper
 * container sharing the app's volumes): `insertOwned` adds a fresh owner row the plant itself inserts; `plant` UPDATEs an operator-named cell.
 *
 * Custody rules:
 *   - The host never opens a DB port: every statement runs inside the lab DB container as one structured engine
 *     `exec` argv admitted by `assertSandboxRuleArgv` (role `lab`) BEFORE the executor sees it; there is no shell, so
 *     the SQL rides as the client's own statement argument (`--command=` / `--execute=` / sqlite's SQL positional).
 *   - Ownership truth is the declared schema graph (columns, primary keys, foreign keys): never
 *     a column-name wordlist. The caller names the cell and, for a cross-tenant ledger cell, the tenant root row; the
 *     host refuses a row whose outbound FK closure reaches any other tenant root row (or none).
 *   - `insertOwned` never touches a pre-existing row: per request ONE `INSERT ... SELECT` copies the owner row's
 *     referenced FK values (engine-typed), references the one row per parent table the owner's own FK closure reaches,
 *     puts the canary into the catalog's required text columns and the engine's `CURRENT_TIMESTAMP` into its required
 *     temporal ones, and copies every other required non-key value verbatim from a same-tenant sibling row of the
 *     table (`db-plant-insert.ts`); without a sibling only an engine-typed fresh value (negative integer, uuid, `{}`)
 *     fills, and a boolean / enum / unsigned / short-text polarity is never guessed: the table refuses. Optional
 *     non-key, non-UNIQUE cells copy that sibling too, a text primary key takes the uuid shape the table's keys share,
 *     and a table whose owner FK is alone UNIQUE and already holds the owner's row refuses (`unique_fk_1to1`). A fresh
 *     row whose engine-defaulted integer / uuid column lands on an existing primary key is deleted and refused.
 *     `plant` UPDATEs one operator-named existing cell. Either value is a fresh host-minted `kovo_tc_<32hex>` (the
 *     prove-host mint grammar), read back by primary key. A planted canary is never evidence on its own: settlement
 *     binds it only through an owner 2xx wire readback (`prove-db-plant-binding.ts`).
 *   - Engine round trips are batched (`db-plant-reads.ts`, `db-plant-insert.ts`): any number of reads ride one
 *     `SELECT` exec and a request batch's INSERTs one fail-stop write exec, while every row keeps its own verdict.
 *   - Every value literal (row keys, the canary) is hex-encoded into the SQL, and every identifier is one the catalog
 *     returned, quoted per engine, so no caller string is ever spliced into SQL text.
 */
import { type DbCatalogReads, DRIVERS } from './db-engine/driver.ts'
import {
  DbPlantProtocolError,
  decodeStreamQuery,
  mapNonEmpty,
  type NonEmpty,
  textOf,
} from './db-engine/stream.ts'
import {
  createSqlClient,
  type DbReadSessionSpawner,
  type SqlClient,
} from './db-plant-read-session.ts'
import {
  canaryCellSql,
  canaryFormatOf,
  columnRefusal,
  insertOwnedBatch,
  mintFormattedCanary,
} from './db-plant-insert.ts'
import {
  type CellMode,
  columnSql,
  existingRoots,
  keyedSpec,
  type QueryRows,
  readFrom,
  keyBoundsReader,
  type ReadMany,
  readSelectMany,
  rowKey,
  scopeVerdict,
  type SelectSpec,
  singlePkOf as singlePk,
  tableScanSpec,
  walkClosures,
} from './db-plant-reads.ts'
import { readCatalogState } from './db-catalog-state-read.ts'
import { buildSchemaGraph } from './db-plant-schema-graph.ts'
import { raiseSequenceFloors, type SequenceFloorReport } from './db-plant-sequence-floor.ts'
import type { SqliteFileQuery, SqliteListing } from './lab-sqlite-archive.ts'

export type DbEngine = 'postgres' | 'mysql' | 'mariadb' | 'sqlite'

/** How the in-container client authenticates: the container's own local auth, or an explicit password env. */
export type DbClientAuth =
  | { readonly kind: 'container_local' }
  | { readonly kind: 'password_env'; readonly password: string }

/** One lab DB reachable only through `exec` into its container. */
export type DbConnection =
  | {
      readonly engine: 'postgres' | 'mysql' | 'mariadb'
      readonly container: string
      readonly user: string
      readonly database: string
      readonly auth: DbClientAuth
    }
  | {
      readonly engine: 'sqlite'
      readonly container: string
      readonly file: string
      /** The helper image as `container`'s own engine loaded it; absent: that engine takes the pinned ref. */
      readonly helperImage?: string
      /** The Kovo run that reads the file: its helpers carry that run's labels. Absent: found outside any run. */
      readonly runId?: string
    }

/**
 * Runs one admitted engine argv (`exec <container> <client> ...`) and resolves the client's stdout; rejects on a
 * non-zero exit. The live lab binding is `runEngineArgv(argv, signal, 'lab', env)`; tests plug a hermetic executor.
 */
export interface DbPlantExecutor {
  /** What the command printed, whatever the command is. */
  run(argv: readonly string[], signal: AbortSignal): Promise<string>
  /** The SQLite files that `query` shows, read as its output streams (live: `listSqliteFiles` of the engine runner). */
  listSqliteFiles(query: SqliteFileQuery, signal: AbortSignal): Promise<SqliteListing>
  /** How its reads travel (`db-plant-read-session.ts`): every executor says so, none falls back in silence. */
  readonly readSession: DbReadSessionSpawner
}

/**
 * One declared foreign key of any width. Every engine's keys follow SQL `MATCH SIMPLE` (MySQL and SQLite report `NONE`
 * and mean it; a Postgres `MATCH FULL` refuses the partly NULL rows on which the two differ): a row with ANY NULL
 * component references nothing, and with every component non-NULL the whole tuple names one parent row.
 */
export type DbForeignKey = DbGraphForeignKey | DbUnresolvedForeignKey

/** One component of a foreign key: the referencing column and the parent column it names. */
export interface DbFkColumn {
  readonly column: string
  /** Referenced column (sqlite's implicit parent-primary-key reference resolved to the parent PK column). */
  readonly refColumn: string
}

/** A foreign key to a table of the graph, its one or more components in key order. */
export interface DbGraphForeignKey {
  readonly target: 'in_graph'
  /** The referenced table's graph key. */
  readonly refTable: string
  readonly columns: NonEmpty<DbFkColumn>
}

/**
 * A foreign key no walk follows: its parent is no table of the graph (`outside_graph`: another database's table, one the
 * session may not read, a partition, a missing one; `refTable` is then a name no table of the graph has), or it names no column and the parent's primary key does not match it component by component (`key_unresolved`).
 */
export interface DbUnresolvedForeignKey {
  readonly target: 'outside_graph' | 'key_unresolved'
  readonly refTable: string
  /** `refColumn` null: the declaration names none. */
  readonly columns: NonEmpty<{ readonly column: string; readonly refColumn: string | null }>
}

/**
 * How SQL addresses a table: its catalog name, under its schema when the engine has them (each quoted on its own). Every
 * row a `partitioned` (Postgres) table answers with is stored in its partitions; a `plain` table is read for its own.
 */
export type DbRelation =
  | { readonly kind: 'plain'; readonly schema: string | null; readonly name: string }
  | { readonly kind: 'partitioned'; readonly schema: string; readonly name: string }

export interface DbTableSchema {
  readonly relation: DbRelation
  readonly columns: ReadonlyMap<string, DbColumnSchema>
  /** Primary-key columns in key order (empty: no declared primary key). */
  readonly primaryKey: readonly string[]
  readonly foreignKeys: readonly DbForeignKey[]
  /** Key columns (in key order) of every non-primary UNIQUE index / constraint over plain columns. */
  readonly uniqueKeys: readonly (readonly string[])[]
  /** The `DbSchemaGraph.unreadableTables` a foreign key of which references this table: rows no read can see. */
  readonly unreadableReferrers: readonly string[]
}

/**
 * The engine's own value class of a column's declared type (type catalog row, charset, affinity), never read from the
 * column's name: `text` character data, `temporal` a date / time instant, `signed_int` / `unsigned_int` an integer,
 * `uuid`, `json`, `boolean`, `enum`, and `other` anything else.
 */
export type DbValueClass =
  | 'text'
  | 'temporal'
  | 'signed_int'
  | 'unsigned_int'
  | 'uuid'
  | 'json'
  | 'boolean'
  | 'enum'
  | 'other'

/**
 * How SQL reads a column's cells: as `text`, a raw-byte type (`BINARY` / `BLOB` / `BIT` / MySQL spatial / `bytea`) as
 * lowercase hex (`bytes_hex`), a MySQL `FLOAT` as its text, which rounds and so never enters a digest (`single_float`),
 * or each cell by its own storage class (`by_storage_class`: SQLite, whose declared types bind no cell).
 */
export type DbCellForm = 'text' | 'bytes_hex' | 'single_float' | 'by_storage_class'

export interface DbColumnSchema {
  readonly declaredType: string
  readonly valueClass: DbValueClass
  /** Declared character length (null: unbounded / not declared). */
  readonly maxLength: number | null
  readonly form: DbCellForm
  /** How a fresh row's INSERT fills it (`DbColumnFill`). */
  readonly fill: DbColumnFill
  /**
   * The decimal scale the engine enforces on a `DECIMAL` / `NUMERIC` column (0: whole numbers only). Null: none is
   * declared, the type is no decimal, or the engine enforces no scale (SQLite), so a cell may hold any fraction.
   */
  readonly numericScale: number | null
  /** An IEEE binary float (SQLite: REAL affinity). */
  readonly isFloatingPoint: boolean
  /** Declared MySQL `TINYINT(1)`: its `boolean` value class is a guess that a key or a cell outside `{0, 1}` refutes. */
  readonly mysqlTinyint1: boolean
}

/** Whether the rows hold every declared foreign key, or the engine has no probe that could tell. */
export type DbForeignKeyIntegrity =
  | { readonly kind: 'probed'; readonly ok: true }
  | {
      readonly kind: 'probed'
      readonly ok: false
      /** Each child table holding a dangling reference, with the parent it names. */
      readonly violations: NonEmpty<{ readonly table: string; readonly refTable: string }>
    }
  | { readonly kind: 'server_checked' }

/**
 * The engine's catalog verdict on who fills a column in an INSERT: `required` (NOT NULL, or a non-rowid sqlite key,
 * with no default: the INSERT must name it), `nullable` (no default: an unnamed cell is NULL), or `engine_filled` (a
 * default, identity / auto-increment / rowid alias, or a GENERATED column: the engine owns the value, never named).
 */
export type DbColumnFill = 'required' | 'nullable' | 'engine_filled'

export interface DbSchemaGraph {
  readonly engine: DbEngine
  /** By graph key: the table's name, or `schema.table` outside Postgres's `public`. */
  readonly tables: ReadonlyMap<string, DbTableSchema>
  /**
   * Graph keys of the tables the catalog names but the session may not read whole, never in `tables`: a read of named
   * tables works without them, a claim over every row of the database refuses (`unreadableTablesOf`).
   */
  readonly unreadableTables: ReadonlySet<string>
}

/** A row addressed by its single-column primary-key value (text form, as the catalog renders it). */
export interface DbRowRef {
  readonly table: string
  readonly pk: string
}

export interface DbCellRef extends DbRowRef {
  readonly column: string
}

/** Cross-tenant cells must sit under exactly the named tenant root row; intra-tenant cells skip the closure walk. */
export type DbPlantScope =
  | { readonly kind: 'cross_tenant'; readonly tenantRoot: DbRowRef }
  | { readonly kind: 'intra_tenant' }

export interface DbPlantRequest {
  readonly cell: DbCellRef
  readonly scope: DbPlantScope
}

export type DbPlantRefusal =
  | 'table_unknown'
  | 'column_unknown'
  | 'column_not_text'
  | 'column_too_short'
  | 'column_is_key'
  | 'no_single_primary_key'
  | 'row_absent'
  | 'cell_already_planted'
  | 'tenant_root_absent'
  | 'composite_foreign_key'
  | 'tenant_unattributed'
  | 'multi_tenant_closure'
  | 'readback_mismatch'
  | 'owner_reference_absent'
  | 'insert_unsatisfiable'
  | 'insert_rejected'
  | 'default_attached_key'
  /** The owner FK column is alone a UNIQUE key and the owner already holds its one row (a 1:1 table). */
  | 'unique_fk_1to1'

/** A fresh row of `table` the plant inserts under the `owner` row (every FK of `table` to it), canary in `column`. */
export interface DbInsertRequest {
  readonly table: string
  readonly column: string
  readonly owner: DbRowRef
  readonly scope: DbPlantScope
}

export interface DbPlantedCanary {
  readonly labProvenance: 'sandbox-lab'
  readonly plaintext: string
  readonly cell: DbCellRef
  readonly scope: DbPlantScope
}

export type DbPlantOutcome =
  | { readonly kind: 'planted'; readonly canary: DbPlantedCanary }
  | { readonly kind: 'refused'; readonly reason: DbPlantRefusal }

/**
 * Exact text lookup over the catalog: rows of `table` where ANY of `columns` equals ANY of `values` (binary-exact).
 * Every value of one lookup rides ONE table scan; a per-value answer is one lookup per value.
 */
export interface DbKeyLookup {
  readonly table: string
  readonly columns: readonly string[]
  readonly values: readonly [string, ...string[]]
}

/** The matched rows' single-column primary keys (text form, deduplicated), or why the catalog refuses the lookup. */
export type DbKeyLookupOutcome =
  | { readonly kind: 'keys'; readonly keys: readonly string[] }
  | {
      readonly kind: 'refused'
      readonly reason: Extract<
        DbPlantRefusal,
        'table_unknown' | 'column_unknown' | 'no_single_primary_key'
      >
    }

/** The `[column, value]` cells a row is selected by: it matches when every one of them is equal (binary-exact). */
export type DbRowKey = NonEmpty<readonly [column: string, value: string]>

/** Exact row select over the catalog: text values of `columns` on every row of `table` holding `key`. */
export interface DbRowSelect {
  readonly table: string
  readonly key: DbRowKey
  readonly columns: readonly [string, ...string[]]
}

/** The selected rows (each aligned with the request's `columns`), or why the catalog refuses the select. */
export type DbRowSelectOutcome =
  | { readonly kind: 'rows'; readonly rows: readonly (readonly (string | null)[])[] }
  | {
      readonly kind: 'refused'
      readonly reason: Extract<DbPlantRefusal, 'table_unknown' | 'column_unknown'>
    }

/**
 * Whole rows by a value any of several columns holds: rows of `table` where ANY of `within` equals (`exact`) or holds
 * anywhere in its text form (`contains`, binary, wildcard-free) ANY of `values`. Unlike a `DbKeyLookup` it needs no
 * single primary key. Callers own the token boundary of a `contains` match.
 */
export interface DbRowMatch {
  readonly table: string
  readonly match: 'exact' | 'contains'
  readonly within: NonEmpty<string>
  readonly values: NonEmpty<string>
  readonly columns: readonly [string, ...string[]]
}

/** KU-3 whole-table scan: `columns` of EVERY row of `table` (`db-row-snapshot.ts` whole-scope reads). */
export interface DbTableScan {
  readonly table: string
  readonly columns: readonly [string, ...string[]]
}

export type DbReadback =
  | { readonly kind: 'value'; readonly value: string | null }
  | { readonly kind: 'row_absent' }

/** What a database is beside its rows, for hashing alone (`db-engine/catalog-state.ts`): sorted rows, one per line. */
export type DbCatalogState =
  | { readonly kind: 'read'; readonly ddl: string; readonly counters: string }
  | { readonly kind: 'refused'; readonly unreadableCounter: string }

export interface DbPlant {
  readonly labProvenance: 'sandbox-lab'
  introspect(signal: AbortSignal): Promise<DbSchemaGraph>
  /** The database's whole declared catalog and every key counter, or the counter the session may not read. */
  catalogState(signal: AbortSignal): Promise<DbCatalogState>
  /** Whether the rows hold every declared foreign key; rejects when a declared key cannot be checked at all. */
  checkForeignKeys(signal: AbortSignal): Promise<DbForeignKeyIntegrity>
  plant(req: DbPlantRequest, signal: AbortSignal): Promise<DbPlantOutcome>
  /** Batched owned inserts (`db-plant-insert.ts`): one outcome per request, in request order. */
  insertOwned(reqs: readonly DbInsertRequest[], signal: AbortSignal): Promise<DbPlantOutcome[]>
  readback(cell: DbCellRef, signal: AbortSignal): Promise<DbReadback>
  /** Batched exact lookups: one outcome per request, every admitted request in ONE engine read. */
  lookupKeys(reqs: readonly DbKeyLookup[], signal: AbortSignal): Promise<DbKeyLookupOutcome[]>
  /**
   * Containment lookup: rows of `table` where ANY of `columns` holds one of `values` anywhere in its text form (binary,
   * wildcard-free). Callers own the token boundary and uniqueness (the seed-adoption fallback for embedded markers).
   */
  lookupContainingKeys(
    reqs: readonly DbKeyLookup[],
    signal: AbortSignal,
  ): Promise<DbKeyLookupOutcome[]>
  /** Batched exact row selects (FK graph walks): one outcome per request, admitted requests in batched reads. */
  selectRows(reqs: readonly DbRowSelect[], signal: AbortSignal): Promise<DbRowSelectOutcome[]>
  /** Batched whole-row selects by a value of any named column (`DbRowMatch`): one outcome per request. */
  selectMatching(reqs: readonly DbRowMatch[], signal: AbortSignal): Promise<DbRowSelectOutcome[]>
  /** Batched whole-table scans: one outcome per request, every row of each table. */
  scanRows(reqs: readonly DbTableScan[], signal: AbortSignal): Promise<DbRowSelectOutcome[]>
  /**
   * `scanRows` for hashing alone (`db-row-digest-stream.ts`): each cell tells its storage class and exact bytes apart
   * (`DbEngineSql.digestCell`), so it is no key, canary or value any other read would match.
   */
  scanDigestRows(reqs: readonly DbTableScan[], signal: AbortSignal): Promise<DbRowSelectOutcome[]>
  /**
   * Runs `body` over a view of this port whose every read rides ONE `REPEATABLE READ READ ONLY` transaction, so reads
   * of several tables never straddle a concurrent write (`SqlClient.readSnapshot`). The view refuses writes and is
   * dead once `body` settles. Rejects when the transaction cannot be opened.
   */
  readSnapshot<T>(signal: AbortSignal, body: (view: DbPlant) => Promise<T>): Promise<T>
  /**
   * Raises every engine-allocated integer key counter upward to its high-entropy floor from `floorBase`
   * (`db-plant-sequence-floor.ts`): fresh app keys never repeat short warmup tokens; existing rows are never written.
   */
  raiseSequenceFloors(floorBase: number, signal: AbortSignal): Promise<SequenceFloorReport>
  /**
   * Rolls back canary rows a startup plant inserted (`kovo-db-plant --auto` post-plant liveness failure): ONE write
   * deleting each row by primary key ONLY while its marker cell still holds exactly its canary (an app row is never
   * matched), in the given order (callers pass children before parents), then ONE read proving every row gone.
   * Throws on any catalog miss or a row that survived.
   */
  deletePlantedRows(rows: readonly DbPlantedRowRef[], signal: AbortSignal): Promise<void>
}

/** A canary row to roll back: its primary key, marker column and the exact canary plaintext it holds. */
export interface DbPlantedRowRef extends DbCellRef {
  readonly plaintext: string
}

// ---------------------------------------------------------------------------
// Port
// ---------------------------------------------------------------------------

/**
 * The lab DB plant port over `conn`, executing through `executor`. Holds per-lab-run state (the schema graph and the
 * planted-cell ledger) for the life of the returned port only.
 */
export function createDbPlant(conn: DbConnection, executor: DbPlantExecutor): DbPlant {
  return plantOver(conn, createSqlClient(conn, executor), { planted: new Map(), schema: null })
}

/** The state a port shares with its snapshot views. */
interface PlantState {
  readonly planted: Map<string, DbPlantedCanary>
  schema: DbSchemaGraph | null
}

function plantOver(conn: DbConnection, client: SqlClient, state: PlantState): DbPlant {
  const d = DRIVERS[conn.engine].sql
  const { planted } = state
  const runSql = client.run
  const query: QueryRows = async (q, what, signal) =>
    decodeStreamQuery(q, await runSql(q.sql, 'read', signal), what)

  /** Every read of the port: any number of `SelectSpec`s in as few engine execs as the ceilings allow. */
  const read: ReadMany = async (specs, signal) =>
    readSelectMany(d, state.schema ?? (await introspect(signal)), specs, query, signal, 'text')

  /** The catalog reads this engine release runs. */
  const catalogReads = async (signal: AbortSignal): Promise<DbCatalogReads> => {
    const { reads } = DRIVERS[conn.engine].catalog
    if (reads.kind === 'any_release') return reads.reads
    const [row] = await query(reads.probe, 'catalog_version', signal)
    if (row === undefined) throw new DbPlantProtocolError('catalog_version: expected one row')
    return reads.readsOf(textOf(row, 'version', 'catalog_version'))
  }

  const introspect = async (signal: AbortSignal): Promise<DbSchemaGraph> => {
    const q = await catalogReads(signal)
    // Four independent read-only catalog queries: issued together, joined in a fixed order.
    const [columns, primaryKeys, foreignKeys, uniqueKeys] = await Promise.all([
      query(q.columns, 'columns', signal),
      query(q.primaryKeys, 'primaryKeys', signal),
      query(q.foreignKeys, 'foreignKeys', signal),
      query(q.uniqueKeys, 'uniqueKeys', signal),
    ])
    const graph = buildSchemaGraph(conn.engine, {
      columns,
      primaryKeys,
      foreignKeys,
      uniqueKeys,
    })
    state.schema = graph
    return graph
  }

  const checkForeignKeys = async (signal: AbortSignal): Promise<DbForeignKeyIntegrity> => {
    const { foreignKeyCheck } = await catalogReads(signal)
    if (foreignKeyCheck.kind === 'server_checked') return foreignKeyCheck
    const what = 'foreignKeyCheck'
    const [first, ...rest] = (await query(foreignKeyCheck.violations, what, signal)).map(r => ({
      table: textOf(r, 't', what),
      refTable: textOf(r, 'rt', what),
    }))
    if (first === undefined) return { kind: 'probed', ok: true }
    return { kind: 'probed', ok: false, violations: [first, ...rest] }
  }

  const readback = async (cell: DbCellRef, signal: AbortSignal): Promise<DbReadback> => {
    const graph = state.schema ?? (await introspect(signal))
    const pk = singlePk(graph, cell.table)
    if (pk === null || !graph.tables.get(cell.table)?.columns.has(cell.column))
      return { kind: 'row_absent' }
    const [rows] = await read([keyedSpec(cell.table, [[pk, cell.pk]], [cell.column])], signal)
    return rows!.length === 1 ? { kind: 'value', value: rows![0]![0]! } : { kind: 'row_absent' }
  }

  /**
   * Null when `start`'s FK closure sits under exactly the scope's tenant root (intra-tenant scope skips the walk):
   * the root is read first and the closure is walked only once the root exists.
   */
  const scopeRefusal = async (
    graph: DbSchemaGraph,
    start: DbRowRef,
    scope: DbPlantScope,
    signal: AbortSignal,
  ): Promise<DbPlantRefusal | null> => {
    if (scope.kind === 'intra_tenant') return null
    if (singlePk(graph, scope.tenantRoot.table) === null) return 'no_single_primary_key'
    const roots = await existingRoots(graph, [scope], read, signal)
    if (!roots.has(rowKey(scope.tenantRoot))) return 'tenant_root_absent'
    return scopeVerdict(
      graph,
      scope,
      roots,
      await walkClosures(graph, [start], read, signal),
      start,
    )
  }

  const write = async (statements: readonly string[], signal: AbortSignal): Promise<void> => {
    await runSql(statements.join(';\n'), 'write', signal)
  }

  const record = (cell: DbCellRef, plaintext: string, scope: DbPlantScope): DbPlantOutcome => {
    const canary: DbPlantedCanary = { labProvenance: 'sandbox-lab', plaintext, cell, scope }
    planted.set(JSON.stringify([cell.table, cell.pk, cell.column]), canary)
    return { kind: 'planted', canary }
  }

  const plant = async (req: DbPlantRequest, signal: AbortSignal): Promise<DbPlantOutcome> => {
    const refuse = (reason: DbPlantRefusal): DbPlantOutcome => ({ kind: 'refused', reason })
    const graph = state.schema ?? (await introspect(signal))
    const { cell, scope } = req
    const bad = columnRefusal(graph, cell.table, cell.column)
    if (bad !== null) return refuse(bad)
    if (planted.has(JSON.stringify([cell.table, cell.pk, cell.column])))
      return refuse('cell_already_planted')
    if ((await readback(cell, signal)).kind !== 'value') return refuse('row_absent')
    const scoped = await scopeRefusal(graph, cell, scope, signal)
    if (scoped !== null) return refuse(scoped)
    const format = canaryFormatOf(graph.tables.get(cell.table)!.columns.get(cell.column)!)
    if (format === null) return refuse('column_too_short')
    const plaintext = mintFormattedCanary(format)
    const pk = singlePk(graph, cell.table)!
    await write(
      [
        `UPDATE ${readFrom(d, graph, cell.table)} SET ${d.ident(cell.column)} = ${canaryCellSql(d, format, plaintext)} ` +
          `WHERE ${d.equals(columnSql(d, graph, cell.table, pk), cell.pk)}`,
      ],
      signal,
    )
    // Read `cell` back by primary key; only an exact `plaintext` match records the planted canary.
    const after = await readback(cell, signal)
    if (after.kind !== 'value' || after.value !== plaintext) return refuse('readback_mismatch')
    return record(cell, plaintext, scope)
  }

  /** The rows of `from.table` any of `within` matches any of `values` in. */
  const matchSpec = (
    from: { readonly table: string; readonly columns: readonly string[] },
    match: DbRowMatch['match'],
    within: NonEmpty<string>,
    values: NonEmpty<string>,
  ): SelectSpec => {
    if (match === 'contains') return { ...from, match, keyColumns: within, keys: values }
    const alone = (cell: string): NonEmpty<string> => [cell]
    return { ...from, match, on: mapNonEmpty(within, alone), tuples: mapNonEmpty(values, alone) }
  }

  /** Every request's matched primary keys in ONE batched read; catalog refusals are decided without a read. */
  const keyLookups = async (
    reqs: readonly DbKeyLookup[],
    match: 'exact' | 'contains',
    signal: AbortSignal,
  ): Promise<DbKeyLookupOutcome[]> => {
    const graph = state.schema ?? (await introspect(signal))
    const staged = reqs.map((req): DbKeyLookupOutcome | SelectSpec => {
      const table = graph.tables.get(req.table)
      if (!table) return { kind: 'refused', reason: 'table_unknown' }
      if (req.columns.some(c => !table.columns.has(c)))
        return { kind: 'refused', reason: 'column_unknown' }
      const pk = singlePk(graph, req.table)
      if (pk === null) return { kind: 'refused', reason: 'no_single_primary_key' }
      const [first, ...rest] = req.columns
      if (first === undefined) return { kind: 'keys', keys: [] }
      return matchSpec({ table: req.table, columns: [pk] }, match, [first, ...rest], req.values)
    })
    const specs = staged.filter((s): s is SelectSpec => !('kind' in s))
    const rows = await read(specs, signal)
    return staged.map(s => {
      if ('kind' in s) return s
      const keys = new Set<string>()
      for (const [key] of rows[specs.indexOf(s)]!) {
        if (key === null || key === undefined)
          throw new DbPlantProtocolError(`lookup ${s.table}: a matched row has a NULL primary key`)
        keys.add(key)
      }
      return { kind: 'keys', keys: [...keys] }
    })
  }

  const selectRows = async (
    reqs: readonly DbRowSelect[],
    signal: AbortSignal,
  ): Promise<DbRowSelectOutcome[]> => {
    const graph = state.schema ?? (await introspect(signal))
    const staged = reqs.map((req): DbRowSelectOutcome | SelectSpec => {
      const table = graph.tables.get(req.table)
      if (!table) return { kind: 'refused', reason: 'table_unknown' }
      if (![...req.key.map(([column]) => column), ...req.columns].every(c => table.columns.has(c)))
        return { kind: 'refused', reason: 'column_unknown' }
      return keyedSpec(req.table, req.key, req.columns)
    })
    return selected(graph, staged, 'text', signal)
  }

  const selectMatching = async (
    reqs: readonly DbRowMatch[],
    signal: AbortSignal,
  ): Promise<DbRowSelectOutcome[]> => {
    const graph = state.schema ?? (await introspect(signal))
    const staged = reqs.map((req): DbRowSelectOutcome | SelectSpec => {
      const table = graph.tables.get(req.table)
      if (!table) return { kind: 'refused', reason: 'table_unknown' }
      if (![...req.within, ...req.columns].every(c => table.columns.has(c)))
        return { kind: 'refused', reason: 'column_unknown' }
      const from = { table: req.table, columns: req.columns }
      return matchSpec(from, req.match, req.within, req.values)
    })
    return selected(graph, staged, 'text', signal)
  }

  /** The staged reads' outcomes, aligned: a refusal as is, every spec's rows from ONE batched read. */
  const selected = async (
    graph: DbSchemaGraph,
    staged: readonly (DbRowSelectOutcome | SelectSpec)[],
    cellMode: CellMode,
    signal: AbortSignal,
  ): Promise<DbRowSelectOutcome[]> => {
    const specs = staged.filter((s): s is SelectSpec => !('kind' in s))
    const rows = await readSelectMany(d, graph, specs, query, signal, cellMode)
    return staged.map(s => ('kind' in s ? s : { kind: 'rows', rows: rows[specs.indexOf(s)]! }))
  }

  const scan = async (
    reqs: readonly DbTableScan[],
    cellMode: CellMode,
    signal: AbortSignal,
  ): Promise<DbRowSelectOutcome[]> => {
    const graph = state.schema ?? (await introspect(signal))
    const staged = reqs.map(req => tableScanSpec(graph, req))
    return selected(graph, staged, cellMode, signal)
  }

  return {
    labProvenance: 'sandbox-lab',
    introspect,
    catalogState: signal => readCatalogState(conn.engine, runSql, signal),
    checkForeignKeys,
    plant,
    insertOwned: async (reqs, signal) => {
      const graph = state.schema ?? (await introspect(signal))
      const ledger = () => [...planted.values()].map(c => c.plaintext)
      const keyBounds = keyBoundsReader(d, graph, query)
      return insertOwnedBatch(
        { d, graph, read, keyBounds, write, record, planted: ledger },
        reqs,
        signal,
      )
    },
    readback,
    lookupKeys: (reqs, signal) => keyLookups(reqs, 'exact', signal),
    lookupContainingKeys: (reqs, signal) => keyLookups(reqs, 'contains', signal),
    selectRows,
    selectMatching,
    scanRows: (reqs, signal) => scan(reqs, 'text', signal),
    scanDigestRows: (reqs, signal) => scan(reqs, 'digest', signal),
    readSnapshot: (signal, body) =>
      client.readSnapshot(signal, run => {
        // A snapshot asked of a view is the one it already rides.
        const inner: SqlClient = { run, readSnapshot: (_signal, nested) => nested(run) }
        return body(plantOver(conn, inner, state))
      }),
    raiseSequenceFloors: async (floorBase, signal) => {
      const graph = state.schema ?? (await introspect(signal))
      const io = {
        engine: conn.engine,
        graph,
        catalog: async (s: AbortSignal) => (await catalogReads(s)).sequences,
        read: (sql: string, s: AbortSignal) => runSql(sql, 'read', s),
        write,
      }
      return raiseSequenceFloors(io, floorBase, signal)
    },
    deletePlantedRows: async (rows, signal) => {
      if (rows.length === 0) return
      const graph = state.schema ?? (await introspect(signal))
      const keyed = rows.map((r): readonly [string, string] => {
        const pk = singlePk(graph, r.table)
        if (pk === null || !graph.tables.get(r.table)?.columns.has(r.column))
          throw new DbPlantProtocolError(
            `rollback ${r.table}: not a single-key table holding ${r.column}`,
          )
        return [pk, r.pk]
      })
      await write(
        rows.map((r, at) => {
          const cell = (column: string) => columnSql(d, graph, r.table, column)
          const where = `${d.equals(cell(keyed[at]![0]), r.pk)} AND ${d.equals(cell(r.column), r.plaintext)}`
          return `DELETE FROM ${readFrom(d, graph, r.table)} WHERE ${where}`
        }),
        signal,
      )
      // Fail closed unless the primary key itself is gone: a row whose marker no longer holds the canary (the delete
      // matched nothing) is a survivor too, never a silent success.
      const left = await read(
        rows.map((r, at) => keyedSpec(r.table, [keyed[at]!], [r.column])),
        signal,
      )
      const kept = rows.filter((_, at) => left[at]!.length > 0)
      if (kept.length > 0)
        throw new DbPlantProtocolError(
          `rollback: ${kept.length} planted row(s) survived the delete`,
        )
    },
  }
}
