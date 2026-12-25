/**
 * DJ-DBDIFF S6b: sibling catalog databases of every server-engine lab DB (`layer: runtime`, `db-plant.ts` sibling).
 * An app whose schema lives outside the image's default database (`POSTGRES_DB`, `MYSQL_DATABASE` /
 * `MARIADB_DATABASE`) keeps its tables in another database of the SAME server; every reader of the lab's databases
 * (seed adoption, the DB row snapshot port, fork live-DB discovery) expands each server connection to the server's
 * other databases through this one path, names read from the engine catalog only:
 *   - PostgreSQL: `pg_database`'s connectable, non-template databases, read through
 *     `conn` itself (its `POSTGRES_USER` is the cluster superuser);
 *   - MySQL / MariaDB: `information_schema.SCHEMATA` minus the engine's own system schemas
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
import { DRIVERS } from './db-engine/driver.ts'
import { decodeStreamQuery, textOf } from './db-engine/stream.ts'
import { sqlRunner } from './db-plant-read-session.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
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

/**
 * The server's other user databases (sorted), listed through the login that sees every one of them (module doc): an app
 * whose schema lives outside the image's own database is planted there.
 */
async function listOtherDatabases(
  conn: ServerConn,
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<string[]> {
  const { databases } = DRIVERS[conn.engine].catalog
  if (databases.kind === 'file_scoped') return []
  let login: DbConnection = conn
  if (databases.login === 'admin') {
    const admin = await resolveAdminDbConnection(conn, exec, signal)
    if (admin.kind === 'refused') throw new Error(`admin login refused: ${admin.detail}`)
    login = admin.conn
  }
  const { others } = databases
  const out = await sqlRunner(login, exec)(others.sql, 'read', signal)
  return decodeStreamQuery(others, out, 'databases')
    .map(r => textOf(r, 'n', 'databases'))
    .sort(byCodePoint)
}

/** Whether `conn`'s client opens `name` as a database, never as a connection string. */
function isPlainDatabaseName(conn: ServerConn, name: string): boolean {
  const { databases } = DRIVERS[conn.engine].catalog
  return databases.kind === 'server_catalog' && databases.isPlainName(name)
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
    names = await listOtherDatabases(login, exec, signal)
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
      others = await listOtherDatabases(conn, exec, signal)
    } catch (err) {
      signal.throwIfAborted()
      gaps.push(`${conn.engine}@${conn.container} databases: ${errText(err)}`)
      continue
    }
    for (const database of others) {
      if (!isPlainDatabaseName(conn, database)) {
        gaps.push(`${conn.engine}@${conn.container}: database name ${database} is not plain`)
        continue
      }
      const sibling: DbConnection = { ...conn, database }
      if (!byKey.has(connKey(sibling))) byKey.set(connKey(sibling), sibling)
    }
  }
  return { conns: [...byKey.values()], gaps }
}
