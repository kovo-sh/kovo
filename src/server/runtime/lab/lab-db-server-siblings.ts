/**
 * DJ-DBDIFF S6b: sibling catalog databases of every server-engine lab DB (`layer: runtime`, `db-plant.ts` sibling).
 * An app whose schema lives outside the image's default database (`POSTGRES_DB`, `MYSQL_DATABASE` /
 * `MARIADB_DATABASE`) keeps its tables in another database of the SAME server; every reader of the lab's databases
 * (seed adoption, the DB row snapshot port, fork live-DB discovery) expands each server connection to the server's
 * other databases through this one path, names read from the engine catalog only:
 *   - PostgreSQL (`listOtherPostgresDatabases`): `pg_database`'s connectable, non-template databases, read through
 *     `conn` itself (its `POSTGRES_USER` is the cluster superuser);
 *   - MySQL / MariaDB (`listOtherMysqlDatabases`): `information_schema.SCHEMATA` minus the engine's own system schemas
 *     and `#mysql50#` legacy-encoded directory names, read through the server's admin login
 *     (`resolveAdminDbConnection`: `root` sees every schema when `*_ROOT_PASSWORD` is attested); each sibling keeps
 *     `conn`'s own login.
 * A MySQL / MariaDB server whose env names no database has the same listing as its only source of databases
 * (`catalogDatabaseConnections`).
 * The expansion is deduplicated per `(container, database)`, so a database reached by two connections is one
 * candidate, and every listing is sorted host-side. A server whose databases cannot be listed (a query failure, a
 * refused admin `_FILE` secret), or a database name the client would read as a connection string, is a `gaps` entry:
 * the caller decides whether that gap refuses (it never silently shrinks the candidates).
 */
import { mysqlRowStream } from './db-plant-dialects.ts'
import { sqlRunner } from './db-plant-sql-client.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { rowsOf, str } from './db-plant-reads.ts'
import { type MysqlServerLogin, redactSecrets, resolveAdminDbConnection } from './lab-db-anchor.ts'

type ServerConn = Extract<DbConnection, { readonly engine: 'postgres' | 'mysql' | 'mariadb' }>

export interface ServerSiblingExpansion {
  /** Every input connection, then each server's sibling databases, deduplicated per `(container, database)`. */
  readonly conns: readonly DbConnection[]
  /** Servers whose databases could not be listed and database names that are not plain (each a detail line). */
  readonly gaps: readonly string[]
}

/** The `(container, database)` identity of a connection. */
export const connKey = (conn: DbConnection): string =>
  `${conn.engine}\u0000${conn.container}\u0000${conn.engine === 'sqlite' ? conn.file : conn.database}`

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

const byCodePoint = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** One catalog read through `conn`, its `{ n }` rows' names sorted host-side. */
async function listNames(
  conn: ServerConn,
  exec: DbPlantExecutor,
  sql: string,
  signal: AbortSignal,
): Promise<string[]> {
  const out = await sqlRunner(conn, exec)(sql, 'read', signal)
  return rowsOf(out, 'databases')
    .map(r => str(r, 'n', 'databases'))
    .sort(byCodePoint)
}

/**
 * The other connectable, non-template databases of a Postgres lab server (sorted), read through `conn` itself: an app
 * whose schema lives outside the image's `POSTGRES_DB` is planted there (the names come from the engine catalog).
 */
function listOtherPostgresDatabases(
  conn: ServerConn & { readonly engine: 'postgres' },
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<string[]> {
  const sql =
    "SELECT COALESCE(json_agg(json_build_object('n', datname) ORDER BY datname), '[]'::json) " +
    'FROM pg_catalog.pg_database WHERE NOT datistemplate AND datallowconn AND datname <> current_database()'
  return listNames(conn, exec, sql, signal)
}

/** The other non-system schemas of a MySQL / MariaDB lab server (sorted), listed through its admin login (module doc). */
async function listOtherMysqlDatabases(
  conn: ServerConn & { readonly engine: 'mysql' | 'mariadb' },
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<string[]> {
  const admin = await resolveAdminDbConnection(conn, exec, signal)
  if (admin.kind === 'refused') throw new Error(`admin login refused: ${admin.detail}`)
  const sql = mysqlRowStream(
    "JSON_OBJECT('n', SCHEMA_NAME)",
    'information_schema.SCHEMATA ' +
      "WHERE SCHEMA_NAME NOT IN ('information_schema', 'performance_schema', 'mysql', 'sys') " +
      "AND SCHEMA_NAME NOT LIKE '#mysql50#%' AND SCHEMA_NAME <> DATABASE()",
  )
  return listNames(admin.conn, exec, sql, signal)
}

/** The databases of a server whose env names none, or why the host knows none of them (value-free). */
export type CatalogDatabases =
  | { readonly kind: 'listed'; readonly conns: readonly MysqlServerLogin[] }
  | { readonly kind: 'unlisted'; readonly detail: string }

/**
 * Every non-system database of the server `login` opens at `information_schema` (`catalog_login`), one connection each
 * and never `information_schema` itself. A failed listing, or a server holding no user database yet, is `unlisted`.
 */
export async function catalogDatabaseConnections(
  login: MysqlServerLogin,
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<CatalogDatabases> {
  let names: string[]
  try {
    names = await listOtherMysqlDatabases(login, exec, signal)
  } catch (err) {
    signal.throwIfAborted()
    return { kind: 'unlisted', detail: redactSecrets(`databases: ${errText(err)}`, [login]) }
  }
  return names.length === 0
    ? { kind: 'unlisted', detail: 'the server lists no user database' }
    : { kind: 'listed', conns: names.map(database => ({ ...login, database })) }
}

/** `conns` plus the sibling databases of each server-engine lab DB among them (module doc). */
export async function expandServerSiblingDatabases(
  conns: readonly DbConnection[],
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<ServerSiblingExpansion> {
  const byKey = new Map<string, DbConnection>()
  const gaps: string[] = []
  for (const conn of conns) if (!byKey.has(connKey(conn))) byKey.set(connKey(conn), conn)
  for (const conn of conns) {
    if (conn.engine === 'sqlite') continue
    let others: string[]
    try {
      others =
        conn.engine === 'postgres'
          ? await listOtherPostgresDatabases({ ...conn, engine: 'postgres' }, exec, signal)
          : await listOtherMysqlDatabases({ ...conn, engine: conn.engine }, exec, signal)
    } catch (err) {
      signal.throwIfAborted()
      gaps.push(`${conn.engine}@${conn.container} databases: ${errText(err)}`)
      continue
    }
    for (const database of others) {
      // psql reads a `--dbname` holding `=` or a URI scheme as a connection string: never a plain database name.
      if (conn.engine === 'postgres' && (database.includes('=') || database.includes('://'))) {
        gaps.push(`postgres@${conn.container}: database name ${database} is not plain`)
        continue
      }
      const sibling: DbConnection = { ...conn, database }
      if (!byKey.has(connKey(sibling))) byKey.set(connKey(sibling), sibling)
    }
  }
  return { conns: [...byKey.values()], gaps }
}
