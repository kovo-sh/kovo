/**
 * Lab DB plant host port (`layer: runtime`, sandbox-lab only): schema / FK introspection and canary planting for the
 * three SQL engines lab compose stacks ship (`postgres` via `psql`, `mysql` / `mariadb` via the client binary the
 * container ships (`lab-db-mysql-client.ts`), `sqlite` via
 * the client ladder of `db-plant-sqlite-client.ts`: `sqlite3`, else `python3` / `node`, else a hardened helper
 * container sharing the app's volumes): `insertOwned` adds a fresh owner row the plant itself inserts; `plant` UPDATEs an operator-named cell.
 *
 * Custody rules:
 *   - The host never opens a DB port: every statement runs inside the lab DB container as one structured engine
 *     `exec` argv admitted by `assertSandboxRuleArgv` (role `lab`) BEFORE the executor sees it; there is no shell, so
 *     the SQL rides as the client's own statement argument (`--command=` / `--execute=` / sqlite's SQL positional).
 *   - Ownership truth is the declared schema graph (columns, primary keys, foreign keys, Postgres row policies): never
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
import { dialectOf } from './db-plant-dialects.ts'
import {
  authEnv,
  createPersistentReadClient,
  type DbReadSessionSpawner,
  type SqlClient,
  type SqlRun,
} from './db-plant-read-session.ts'
import {
  canaryCellSql,
  canaryFormatOf,
  columnRefusal,
  insertOwnedBatch,
  mintFormattedCanary,
} from './db-plant-insert.ts'
import {
  DbPlantProtocolError,
  existingRoots,
  type JsonRow,
  type KeyBoundsRead,
  nullableStr,
  num,
  type ReadMany,
  readKeyBounds,
  readSelectMany,
  rowKey,
  rowsOf,
  scopeVerdict,
  type SelectSpec,
  singlePkOf as singlePk,
  str,
  tableScanSpec,
  walkClosures,
} from './db-plant-reads.ts'
import { raiseSequenceFloors, type SequenceFloorReport } from './db-plant-sequence-floor.ts'
import { type SqliteAccess, type SqliteClient, sqliteClientArgv } from './db-plant-sqlite-client.ts'
import { describeSqliteClientResolution, resolveSqliteClient } from './lab-db-discovery.ts'
import { serverClientBin } from './lab-db-mysql-client.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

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
  | { readonly engine: 'sqlite'; readonly container: string; readonly file: string }

/**
 * Runs one admitted engine argv (`exec <container> <client> ...`) and resolves the client's stdout; rejects on a
 * non-zero exit. The live lab binding is `runEngineArgv(argv, signal, 'lab', env)`; tests plug a hermetic executor.
 */
export interface DbPlantExecutor {
  run(argv: readonly string[], signal: AbortSignal): Promise<string>
  /** Persistent read sessions (`db-plant-read-session.ts`); absent -> every read is a one-shot `run`. */
  readonly readSession?: DbReadSessionSpawner
}

export interface DbForeignKey {
  readonly column: string
  readonly refTable: string
  /** Referenced column (sqlite's implicit parent-primary-key reference resolved to the parent PK column). */
  readonly refColumn: string
}

export interface DbTableSchema {
  readonly columns: ReadonlyMap<string, DbColumnSchema>
  /** Primary-key columns in key order (empty: no declared primary key). */
  readonly primaryKey: readonly string[]
  /** Single-column foreign keys; a composite foreign key fails FK-closure walks closed. */
  readonly foreignKeys: readonly DbForeignKey[]
  readonly compositeForeignKeys: number
  /** Key columns (in key order) of every non-primary UNIQUE index / constraint over plain columns. */
  readonly uniqueKeys: readonly (readonly string[])[]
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

export interface DbColumnSchema {
  readonly declaredType: string
  readonly valueClass: DbValueClass
  /** Declared character length (null: unbounded / not declared). */
  readonly maxLength: number | null
  /** How a fresh row's INSERT fills it (`DbColumnFill`). */
  readonly fill: DbColumnFill
}

/**
 * The engine's catalog verdict on who fills a column in an INSERT: `required` (NOT NULL, or a non-rowid sqlite key,
 * with no default: the INSERT must name it), `nullable` (no default: an unnamed cell is NULL), or `engine_filled` (a
 * default, identity / auto-increment / rowid alias, or a GENERATED column: the engine owns the value, never named).
 */
export type DbColumnFill = 'required' | 'nullable' | 'engine_filled'

/** A Postgres row-level-security policy (`pg_policies`), surfaced verbatim for reasoning. */
export interface DbRowPolicy {
  readonly table: string
  readonly name: string
  readonly command: string
  readonly using: string | null
}

export interface DbSchemaGraph {
  readonly engine: DbEngine
  readonly tables: ReadonlyMap<string, DbTableSchema>
  readonly rowPolicies: readonly DbRowPolicy[]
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

/** Exact row select over the catalog: text values of `columns` on every row of `table` whose `keyColumn` equals `key`. */
export interface DbRowSelect {
  readonly table: string
  readonly keyColumn: string
  readonly key: string
  readonly columns: readonly [string, ...string[]]
}

/** The selected rows (each aligned with the request's `columns`), or why the catalog refuses the select. */
export type DbRowSelectOutcome =
  | { readonly kind: 'rows'; readonly rows: readonly (readonly (string | null)[])[] }
  | {
      readonly kind: 'refused'
      readonly reason: Extract<DbPlantRefusal, 'table_unknown' | 'column_unknown'>
    }

/** KU-3 whole-table scan: `columns` of EVERY row of `table` (`db-row-snapshot.ts` whole-scope reads). */
export interface DbTableScan {
  readonly table: string
  readonly columns: readonly [string, ...string[]]
}

export type DbReadback =
  | { readonly kind: 'value'; readonly value: string | null }
  | { readonly kind: 'row_absent' }

export interface DbPlant {
  readonly labProvenance: 'sandbox-lab'
  introspect(signal: AbortSignal): Promise<DbSchemaGraph>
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
  /** Batched whole-table scans: one outcome per request, every row of each table. */
  scanRows(reqs: readonly DbTableScan[], signal: AbortSignal): Promise<DbRowSelectOutcome[]>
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

type ServerConnection = Exclude<DbConnection, { readonly engine: 'sqlite' }>

/** The structured server-engine argv running `sql` once inside the DB container (no shell, no host network). */
function engineArgv(conn: ServerConnection, sql: string, bin: string): string[] {
  switch (conn.engine) {
    case 'postgres':
      return [
        'exec',
        ...authEnv(conn.auth, 'PGPASSWORD'),
        conn.container,
        bin,
        '--no-psqlrc',
        '--quiet',
        '--tuples-only',
        '--no-align',
        '--set=ON_ERROR_STOP=1',
        `--username=${conn.user}`,
        `--dbname=${conn.database}`,
        `--command=${sql}`,
      ]
    case 'mysql':
    case 'mariadb':
      return [
        'exec',
        ...authEnv(conn.auth, 'MYSQL_PWD'),
        conn.container,
        bin,
        '--batch',
        '--raw',
        '--skip-column-names',
        `--user=${conn.user}`,
        `--database=${conn.database}`,
        `--execute=${sql}`,
      ]
    default:
      return assertNever(conn.engine)
  }
}

/**
 * Where a SQLite port's client stands: `fast_path` runs the in-container `sqlite3` CLI until one of its execs fails;
 * that failure resolves the client ladder once (`resolveSqliteClient`) and the port keeps the `resolved` client.
 */
type SqliteLadderState =
  | { readonly kind: 'fast_path' }
  | { readonly kind: 'resolved'; readonly client: SqliteClient }

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/**
 * Runs `sql` once through `conn`'s client. A SQLite `read` opens the file read-only, so a misdetected or absent path
 * is refused instead of created as an empty database. A failed fast-path `sqlite3` exec is re-thrown verbatim when the
 * ladder finds `sqlite3` present (a genuine SQL / file failure); otherwise it is replayed once on the resolved rung,
 * and with no rung available the port fails with the ladder's `no_sqlite_client` diagnostic.
 */
export function sqlRunner(conn: DbConnection, executor: DbPlantExecutor): SqlRun {
  return createSqlClient(conn, executor).run
}

/** `conn`'s client: the statement runner (`sqlRunner`) and the read snapshots over the same client resolution. */
function createSqlClient(conn: DbConnection, executor: DbPlantExecutor): SqlClient {
  const exec = (argv: string[], signal: AbortSignal): Promise<string> => {
    assertSandboxRuleArgv(argv, 'lab')
    return executor.run(argv, signal)
  }
  if (conn.engine !== 'sqlite')
    return createPersistentReadClient(conn, executor, async (sql, _a, signal) =>
      exec(engineArgv(conn, sql, await serverClientBin(conn, executor, signal)), signal),
    )
  let ladder: SqliteLadderState = { kind: 'fast_path' }
  // Until one fast-path exec succeeds or the ladder resolves, ONE exec probes the client and concurrent execs wait on
  // it, so parallel reads never resolve the ladder several times.
  let fastPathProven = false
  let probing: Promise<void> | null = null
  const cli = createPersistentReadClient(conn, executor, (sql, access, signal) =>
    exec(sqliteClientArgv(conn, { kind: 'sqlite3_cli' }, sql, access), signal),
  )
  const once = async (sql: string, access: SqliteAccess, signal: AbortSignal): Promise<string> => {
    if (ladder.kind === 'resolved')
      return ladder.client.kind === 'sqlite3_cli'
        ? cli.run(sql, access, signal)
        : exec(sqliteClientArgv(conn, ladder.client, sql, access), signal)
    try {
      const out = await cli.run(sql, access, signal)
      fastPathProven = true
      return out
    } catch (err) {
      signal.throwIfAborted()
      const resolution = await resolveSqliteClient(conn, executor, signal)
      if (resolution.kind === 'no_sqlite_client')
        throw new Error(
          `sqlite ${conn.file}: ${errText(err)}; ${describeSqliteClientResolution(resolution)}`,
          { cause: err },
        )
      ladder = { kind: 'resolved', client: resolution.client }
      if (resolution.client.kind === 'sqlite3_cli') throw err
      return exec(sqliteClientArgv(conn, resolution.client, sql, access), signal)
    }
  }
  const settled = (): boolean => fastPathProven || ladder.kind === 'resolved'
  const run: SqlRun = async (sql, access, signal) => {
    while (!settled() && probing !== null) await probing
    if (settled()) return once(sql, access, signal)
    const probe = once(sql, access, signal)
    const clear = (): void => void (probing = null)
    probing = probe.then(clear, clear)
    return probe
  }
  return {
    run,
    readSnapshot: async (signal, body) => {
      // One read settles which client the container has before a transaction is opened on it.
      if (!settled()) await run('SELECT 1', 'read', signal)
      return ladder.kind === 'resolved' && ladder.client.kind !== 'sqlite3_cli'
        ? body(run)
        : cli.readSnapshot(signal, body)
    },
  }
}

// ---------------------------------------------------------------------------
// Catalog rows (validated, fail closed)
// ---------------------------------------------------------------------------

function valueClass(row: JsonRow, key: string, what: string): DbValueClass {
  const v = str(row, key, what)
  switch (v) {
    case 'text':
    case 'temporal':
    case 'signed_int':
    case 'unsigned_int':
    case 'uuid':
    case 'json':
    case 'boolean':
    case 'enum':
    case 'other':
      return v
    default:
      throw new DbPlantProtocolError(`${what}.${key}: ${JSON.stringify(v)} is not a DbValueClass`)
  }
}

function columnFill(row: JsonRow, key: string, what: string): DbColumnFill {
  const v = str(row, key, what)
  switch (v) {
    case 'required':
    case 'nullable':
    case 'engine_filled':
      return v
    default:
      throw new DbPlantProtocolError(`${what}.${key}: ${JSON.stringify(v)} is not a DbColumnFill`)
  }
}

interface MutableTable {
  readonly columns: Map<string, DbColumnSchema>
  readonly pk: { column: string; seq: number }[]
  readonly fks: Map<
    string,
    { seq: number; column: string; refTable: string; refColumn: string | null }[]
  >
  readonly uniques: Map<string, { seq: number; column: string }[]>
}

function buildSchemaGraph(
  engine: DbEngine,
  columns: readonly JsonRow[],
  primaryKeys: readonly JsonRow[],
  foreignKeys: readonly JsonRow[],
  uniqueKeys: readonly JsonRow[],
  policies: readonly JsonRow[],
): DbSchemaGraph {
  const tables = new Map<string, MutableTable>()
  const tableOf = (name: string): MutableTable => {
    const existing = tables.get(name)
    if (existing) return existing
    const created: MutableTable = { columns: new Map(), pk: [], fks: new Map(), uniques: new Map() }
    tables.set(name, created)
    return created
  }
  for (const r of columns) {
    const len = r['len'] === null ? null : num(r, 'len', 'columns')
    tableOf(str(r, 't', 'columns')).columns.set(str(r, 'c', 'columns'), {
      declaredType: str(r, 'ty', 'columns'),
      valueClass: valueClass(r, 'cls', 'columns'),
      maxLength: len,
      fill: columnFill(r, 'fill', 'columns'),
    })
  }
  for (const r of primaryKeys)
    tableOf(str(r, 't', 'primaryKeys')).pk.push({
      column: str(r, 'c', 'primaryKeys'),
      seq: num(r, 'seq', 'primaryKeys'),
    })
  for (const r of foreignKeys) {
    const fks = tableOf(str(r, 't', 'foreignKeys')).fks
    const key = str(r, 'k', 'foreignKeys')
    fks.set(key, [
      ...(fks.get(key) ?? []),
      {
        seq: num(r, 'seq', 'foreignKeys'),
        column: str(r, 'c', 'foreignKeys'),
        refTable: str(r, 'rt', 'foreignKeys'),
        refColumn: nullableStr(r, 'rc', 'foreignKeys'),
      },
    ])
  }
  for (const r of uniqueKeys) {
    const uniques = tableOf(str(r, 't', 'uniqueKeys')).uniques
    const key = str(r, 'k', 'uniqueKeys')
    const part = { seq: num(r, 'seq', 'uniqueKeys'), column: str(r, 'c', 'uniqueKeys') }
    uniques.set(key, [...(uniques.get(key) ?? []), part])
  }
  const primaryKeyOf = (t: MutableTable): string[] =>
    [...t.pk].sort((a, b) => a.seq - b.seq).map(p => p.column)
  const graph = new Map<string, DbTableSchema>()
  for (const [name, t] of tables) {
    const single = [...t.fks.values()].filter(parts => parts.length === 1).map(parts => parts[0]!)
    graph.set(name, {
      columns: t.columns,
      primaryKey: primaryKeyOf(t),
      foreignKeys: single.map(fk => {
        const parent = tables.get(fk.refTable)
        const parentPk = parent ? primaryKeyOf(parent) : []
        // sqlite `REFERENCES parent` without a column names the parent's (single) primary key.
        const refColumn = fk.refColumn ?? (parentPk.length === 1 ? parentPk[0]! : '')
        return { column: fk.column, refTable: fk.refTable, refColumn }
      }),
      compositeForeignKeys: t.fks.size - single.length,
      uniqueKeys: [...t.uniques.values()].map(parts =>
        [...parts].sort((a, b) => a.seq - b.seq).map(p => p.column),
      ),
    })
  }
  const rowPolicies = policies.map(r => ({
    table: str(r, 't', 'rowPolicies'),
    name: str(r, 'name', 'rowPolicies'),
    command: str(r, 'cmd', 'rowPolicies'),
    using: nullableStr(r, 'q', 'rowPolicies'),
  }))
  return { engine, tables: graph, rowPolicies }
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
  const d = dialectOf(conn.engine)
  const { planted } = state
  const runSql = client.run
  const query = async (sql: string, what: string, signal: AbortSignal): Promise<JsonRow[]> =>
    rowsOf(await runSql(sql, 'read', signal), what)

  /** Every read of the port: any number of `SelectSpec`s in as few engine execs as the ceilings allow. */
  const read: ReadMany = (specs, signal) => readSelectMany(d, specs, query, signal)

  const introspect = async (signal: AbortSignal): Promise<DbSchemaGraph> => {
    const q = d.introspection
    // Five independent read-only catalog queries: issued together, joined in a fixed order.
    const [columns, primaryKeys, foreignKeys, uniqueKeys, policies] = await Promise.all([
      query(q.columns, 'columns', signal),
      query(q.primaryKeys, 'primaryKeys', signal),
      query(q.foreignKeys, 'foreignKeys', signal),
      query(q.uniqueKeys, 'uniqueKeys', signal),
      q.rowPolicies === null ? Promise.resolve([]) : query(q.rowPolicies, 'rowPolicies', signal),
    ])
    const graph = buildSchemaGraph(
      conn.engine,
      columns,
      primaryKeys,
      foreignKeys,
      uniqueKeys,
      policies,
    )
    state.schema = graph
    return graph
  }

  const readback = async (cell: DbCellRef, signal: AbortSignal): Promise<DbReadback> => {
    const graph = state.schema ?? (await introspect(signal))
    const pk = singlePk(graph, cell.table)
    if (pk === null || !graph.tables.get(cell.table)?.columns.has(cell.column))
      return { kind: 'row_absent' }
    const spec = {
      table: cell.table,
      keyColumns: [pk],
      keys: [cell.pk],
      columns: [cell.column],
    } as const
    const [rows] = await read([{ ...spec, match: 'exact' }], signal)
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
        `UPDATE ${d.ident(cell.table)} SET ${d.ident(cell.column)} = ${canaryCellSql(d, format, plaintext)} ` +
          `WHERE ${d.equals(d.ident(pk), cell.pk)}`,
      ],
      signal,
    )
    // Read `cell` back by primary key; only an exact `plaintext` match records the planted canary.
    const after = await readback(cell, signal)
    if (after.kind !== 'value' || after.value !== plaintext) return refuse('readback_mismatch')
    return record(cell, plaintext, scope)
  }

  /** Every request's matched primary keys in ONE batched read; catalog refusals are decided without a read. */
  const keyLookups = async (
    reqs: readonly DbKeyLookup[],
    match: SelectSpec['match'],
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
      return {
        table: req.table,
        keyColumns: [first, ...rest],
        keys: req.values,
        columns: [pk],
        match,
      }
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
    scans: readonly DbTableScan[] = [],
  ): Promise<DbRowSelectOutcome[]> => {
    const graph = state.schema ?? (await introspect(signal))
    const staged = reqs.map((req): DbRowSelectOutcome | SelectSpec => {
      const table = graph.tables.get(req.table)
      if (!table) return { kind: 'refused', reason: 'table_unknown' }
      if (![req.keyColumn, ...req.columns].every(c => table.columns.has(c)))
        return { kind: 'refused', reason: 'column_unknown' }
      const { keyColumn, key, columns } = req
      return { table: req.table, keyColumns: [keyColumn], keys: [key], columns, match: 'exact' }
    })
    staged.push(...scans.map(req => tableScanSpec(graph, req)))
    const specs = staged.filter((s): s is SelectSpec => !('kind' in s))
    const rows = await read(specs, signal)
    return staged.map(s => ('kind' in s ? s : { kind: 'rows', rows: rows[specs.indexOf(s)]! }))
  }

  return {
    labProvenance: 'sandbox-lab',
    introspect,
    plant,
    insertOwned: async (reqs, signal) => {
      const graph = state.schema ?? (await introspect(signal))
      const keyBounds: KeyBoundsRead = (specs, s) => readKeyBounds(d, specs, query, s)
      const ledger = () => [...planted.values()].map(c => c.plaintext)
      return insertOwnedBatch(
        { d, graph, read, keyBounds, write, record, planted: ledger },
        reqs,
        signal,
      )
    },
    readback,
    lookupKeys: (reqs, signal) => keyLookups(reqs, 'exact', signal),
    lookupContainingKeys: (reqs, signal) => keyLookups(reqs, 'contains', signal),
    selectRows: (reqs, signal) => selectRows(reqs, signal),
    scanRows: (reqs, signal) => selectRows([], signal, reqs),
    readSnapshot: (signal, body) =>
      client.readSnapshot(signal, run => {
        // A snapshot asked of a view is the one it already rides.
        const inner: SqlClient = { run, readSnapshot: (_signal, nested) => nested(run) }
        return body(plantOver(conn, inner, state))
      }),
    raiseSequenceFloors: async (floorBase, signal) => {
      const graph = state.schema ?? (await introspect(signal))
      return raiseSequenceFloors({ engine: conn.engine, d, graph, query, write }, floorBase, signal)
    },
    deletePlantedRows: async (rows, signal) => {
      if (rows.length === 0) return
      const graph = state.schema ?? (await introspect(signal))
      const specs = rows.map((r): SelectSpec => {
        const pk = singlePk(graph, r.table)
        if (pk === null || !graph.tables.get(r.table)?.columns.has(r.column))
          throw new DbPlantProtocolError(
            `rollback ${r.table}: not a single-key table holding ${r.column}`,
          )
        return {
          table: r.table,
          keyColumns: [pk],
          keys: [r.pk],
          columns: [r.column],
          match: 'exact',
        }
      })
      await write(
        rows.map((r, at) => {
          const where = `${d.equals(d.ident(specs[at]!.keyColumns[0]!), r.pk)} AND ${d.equals(d.ident(r.column), r.plaintext)}`
          return `DELETE FROM ${d.ident(r.table)} WHERE ${where}`
        }),
        signal,
      )
      // Fail closed unless the primary key itself is gone: a row whose marker no longer holds the canary (the delete
      // matched nothing) is a survivor too, never a silent success.
      const left = await read(specs, signal)
      const kept = rows.filter((_, at) => left[at]!.length > 0)
      if (kept.length > 0)
        throw new DbPlantProtocolError(
          `rollback: ${kept.length} planted row(s) survived the delete`,
        )
    },
  }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled DbPlant variant ${JSON.stringify(value)}`)
}
