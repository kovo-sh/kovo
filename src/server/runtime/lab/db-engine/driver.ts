/**
 * The one dialect seam of the lab DB plane (`layer: runtime`): everything that differs between the database engines (SQL
 * text, catalog queries, client command lines) behind one closed record, {@link DRIVERS}. A driver is data and pure text
 * renderers; only `wire.resolve` runs anything, through the caller's executor. Reads, walks, sessions and digests stay
 * single engine-free implementations over it.
 *
 * Every value enters SQL as hex digits and every identifier is one the catalog returned, quoted per engine, so no caller
 * string is ever spliced into SQL text.
 */
import type {
  DbCellForm,
  DbConnection,
  DbEngine,
  DbPlantExecutor,
  DbRelation,
  DbSchemaGraph,
} from '../db-plant.ts'
import type { SqliteAccess, SqliteClient } from '../db-plant-sqlite-client.ts'
import { MYSQL_MARIADB_DRIVER } from './mysql-mariadb.ts'
import { POSTGRES_DRIVER } from './postgres.ts'
import { SQLITE_DRIVER } from './sqlite.ts'
import type { NonEmpty, StreamQuery } from './stream.ts'

declare const sqlOperandSym: unique symbol

/**
 * A column expression already lowered for its cell form (a raw-byte column as hex), minted by a driver alone: a bare
 * column name cannot reach a text form or a comparison.
 */
export interface SqlOperand {
  readonly sql: string
  /** The cell form `sql` was lowered from: what a digest needs to render the cell losslessly. */
  readonly form: DbCellForm
  readonly [sqlOperandSym]: true
}

export type DbEngineFamily = 'postgres' | 'mysql_mariadb' | 'sqlite'

export interface DbEngineSql {
  ident(name: string): string
  /**
   * `rel` as the source of a `SELECT` / the target of an `UPDATE` or `DELETE`: its own rows only. A Postgres parent of
   * `INHERITS` children answers for their rows too unless read `ONLY`; a partitioned table holds none of its own.
   */
  readFrom(rel: DbRelation): string
  /** `rel`'s bare qualified name: the target of an `INSERT`, and the source of a key `MAX` over every child's rows. */
  insertInto(rel: DbRelation): string
  column(name: string, form: DbCellForm): SqlOperand
  nullOperand(): SqlOperand
  /** The greatest value of `op`. */
  max(op: SqlOperand): SqlOperand
  /** Text literal of `value`. */
  literal(value: string): string
  /** `value` as the engine's own `uuid` / `json` type. */
  typed(type: 'UUID' | 'JSON', value: string): string
  /** `op` as text: the form keys and readbacks carry. */
  asText(op: SqlOperand): string
  /** `op` as the text a digest hashes, never a key or a readback: two cells the engine tells apart never share one. */
  digestCell(op: SqlOperand): string
  /** Exact (binary) equality of `op`'s text form and `value`. */
  equals(op: SqlOperand, value: string): string
  /** Exact equality of `ops`, component by component, and any of `tuples`: `(op0 = v0 AND op1 = v1) OR ...`. */
  inTuples(ops: NonEmpty<SqlOperand>, tuples: NonEmpty<NonEmpty<string>>): string
  /** Binary (case-sensitive, wildcard-free) containment of `value` anywhere in `op`'s text form. */
  contains(op: SqlOperand, value: string): string
  /** One statement answering `cells` of every row of `from` in the framing `decodeStreamRows` reads. */
  streamRows(cells: NonEmpty<string>, from: string): string
}

/**
 * One row per table column: `t` the table's graph key, `ns` / `rel` its schema (NULL: the engine has none) and name,
 * `part` / `denied` (`0` / `1`) whether it is partitioned / the session may not read the column, `c` the column, `ty` its
 * declared type, `form` its `DbCellForm`, `len` its declared character length, `fill` its `DbColumnFill`, `cls` its
 * `DbValueClass`, `scale` its enforced decimal scale (NULL: none), `flt` / `tiny1` (`0` / `1`) whether it is an IEEE
 * float / a MySQL `TINYINT(1)`.
 */
export type DbColumnKey =
  | 't'
  | 'ns'
  | 'rel'
  | 'part'
  | 'denied'
  | 'c'
  | 'ty'
  | 'form'
  | 'len'
  | 'fill'
  | 'cls'
  | 'scale'
  | 'flt'
  | 'tiny1'

/** An engine-allocated integer key counter, as its catalog row describes it. */
export interface DbSequenceCounter {
  readonly sequence: string
  /** `denied`: the session may not read or raise it, or may not read the key column bounding it. */
  readonly access: 'raisable' | 'denied'
  /** The value the engine allocates next. */
  readonly next: bigint
  /** The highest value the counter (and its column type) may hold. */
  readonly ceiling: bigint
  readonly ascending: boolean
  /** The key whose greatest value bounds the counter from below. */
  readonly key:
    | { readonly kind: 'column'; readonly relation: DbRelation; readonly column: string }
    | { readonly kind: 'primary_key_of'; readonly table: string }
    | { readonly kind: 'untied' }
  /** The statement making `target` the next allocated value; it never lowers the counter. */
  raiseTo(target: bigint): string
}

export interface DbSequenceCatalog {
  /** A read answering no row while the database has no counter storage yet, when `sql` could not run (null: always runs). */
  readonly present: StreamQuery<'n'> | null
  readonly sql: string
  /** The counters of `sql`'s whole stdout. */
  countersOf(stdout: string): DbSequenceCounter[]
  /** The tables of `graph` whose integer keys the engine allocates with no counter to raise, given those `tracked` name. */
  untrackedTables(graph: DbSchemaGraph, tracked: ReadonlySet<string>): string[]
}

/** How a database is asked whether its rows hold its declared foreign keys. */
export type DbForeignKeyCheckRead =
  /** One row per child table `t` with a dangling reference and the parent `rt` it names, both as declared. */
  | { readonly kind: 'probe'; readonly violations: StreamQuery<'t' | 'rt'> }
  /** The server checks each write itself and has no whole-database probe. */
  | { readonly kind: 'server_checked' }

/** The catalog reads of one engine release. `seq` orders the components of a multi-column key. */
export interface DbCatalogReads {
  readonly columns: StreamQuery<DbColumnKey>
  readonly primaryKeys: StreamQuery<'t' | 'c' | 'seq'>
  /**
   * One row per component of the foreign key `k`: `rt` the referenced table's graph key and `in` whether this database
   * holds it (`0`: `rt` is a bare name in the database `rns`); `rc` is NULL where the declaration names no column.
   */
  readonly foreignKeys: StreamQuery<'t' | 'k' | 'seq' | 'c' | 'in' | 'rns' | 'rt' | 'rc'>
  /** Key columns of every non-primary, non-partial UNIQUE index / constraint over plain columns. */
  readonly uniqueKeys: StreamQuery<'t' | 'k' | 'seq' | 'c'>
  readonly foreignKeyCheck: DbForeignKeyCheckRead
  readonly sequences: DbSequenceCatalog
}

export interface DbEngineCatalog {
  readonly reads:
    | { readonly kind: 'any_release'; readonly reads: DbCatalogReads }
    | {
        readonly kind: 'by_release'
        /** One row holding the engine's own release text. */
        readonly probe: StreamQuery<'version'>
        readsOf(version: string): DbCatalogReads
      }
  readonly databases:
    | { readonly kind: 'file_scoped' }
    | {
        readonly kind: 'server_catalog'
        /** The server's other user databases, unordered. */
        readonly others: StreamQuery<'n'>
        /** Whose login sees every one of them. */
        readonly login: 'own' | 'admin'
        /** Whether the client opens `name` as a database, never as a connection string. */
        isPlainName(name: string): boolean
      }
}

/** The client binary speaking for a connection, resolved in its container. */
export type ResolvedClient =
  | { readonly kind: 'psql' }
  | { readonly kind: 'mysql_family'; readonly bin: string }
  | SqliteClient

export type DbClientMode =
  /** A long-lived read client fed frames over stdin. */
  | { readonly kind: 'session' }
  | { readonly kind: 'one_shot'; readonly access: SqliteAccess; readonly sql: string }
  /** A read whose answer may be larger than memory: the client prints each row as it comes and keeps none. */
  | { readonly kind: 'row_by_row'; readonly sql: string }
  /** The server's OWN settings: a client-set time zone / encoding would hide the configured one in `pg_settings`. */
  | { readonly kind: 'server_settings'; readonly sql: string }
  /** The server's statement log is being read: this session's own statements never enter it. */
  | { readonly kind: 'unlogged'; readonly sql: string }

export interface DbEngineWire {
  /** The client `conn`'s container ships; rejects naming every candidate when it ships none. */
  resolve(
    conn: DbConnection,
    exec: Pick<DbPlantExecutor, 'run'>,
    signal: AbortSignal,
  ): Promise<ResolvedClient>
  /** The structured engine argv (no shell, no host network), pinned to one wire encoding and time zone. */
  argv(conn: DbConnection, client: ResolvedClient, mode: DbClientMode): string[]
  /** One statement for a `session` client, then `sentinel` on a line of its own. */
  frame(client: ResolvedClient, sql: string, sentinel: string): string
  /** Opens one read-only transaction whose every later read sees the database as of one instant. */
  readonly openSnapshot: string
}

export interface DbEngineDriver {
  readonly family: DbEngineFamily
  readonly sql: DbEngineSql
  readonly catalog: DbEngineCatalog
  readonly wire: DbEngineWire
}

export const DRIVERS: Readonly<Record<DbEngine, DbEngineDriver>> = {
  postgres: POSTGRES_DRIVER,
  mysql: MYSQL_MARIADB_DRIVER,
  mariadb: MYSQL_MARIADB_DRIVER,
  sqlite: SQLITE_DRIVER,
}
