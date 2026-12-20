/**
 * DJ-DBDIFF S6b: sibling catalog databases of every PostgreSQL lab server (`layer: runtime`, `db-plant.ts` sibling).
 * An app whose schema lives outside the image's `POSTGRES_DB` (the server's default database) keeps its tables in
 * another database of the SAME server; every reader of the lab's databases (seed adoption, the DB row snapshot port)
 * expands each PostgreSQL connection to the server's other connectable, non-template databases
 * (`listOtherPostgresDatabases`, names from the engine catalog) through this one path.
 * The expansion is deduplicated per `(container, database)`, so a database reached by two connections is one
 * candidate. A server whose databases cannot be listed, or a database whose name psql would read as a connection
 * string, is a `gaps` entry: the caller decides whether that gap refuses (it never silently shrinks the candidates).
 */
import { listOtherPostgresDatabases, type DbConnection, type DbPlantExecutor } from './db-plant.ts'

export interface PostgresSiblingExpansion {
  /** Every input connection, then each server's sibling databases, deduplicated per `(container, database)`. */
  readonly conns: readonly DbConnection[]
  /** Servers whose databases could not be listed and database names that are not plain (each a detail line). */
  readonly gaps: readonly string[]
}

const connKey = (conn: DbConnection): string =>
  `${conn.engine}\u0000${conn.container}\u0000${conn.engine === 'sqlite' ? conn.file : conn.database}`

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** `conns` plus the sibling databases of each PostgreSQL server among them (module doc). */
export async function expandPostgresSiblingDatabases(
  conns: readonly DbConnection[],
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<PostgresSiblingExpansion> {
  const byKey = new Map<string, DbConnection>()
  const gaps: string[] = []
  for (const conn of conns) if (!byKey.has(connKey(conn))) byKey.set(connKey(conn), conn)
  for (const conn of conns) {
    if (conn.engine !== 'postgres') continue
    let others: string[]
    try {
      others = await listOtherPostgresDatabases({ ...conn, engine: 'postgres' }, exec, signal)
    } catch (err) {
      signal.throwIfAborted()
      gaps.push(`postgres@${conn.container} databases: ${errText(err)}`)
      continue
    }
    for (const database of others) {
      // psql reads a `--dbname` holding `=` or a URI scheme as a connection string: never a plain database name.
      if (database.includes('=') || database.includes('://')) {
        gaps.push(`postgres@${conn.container}: database name ${database} is not plain`)
        continue
      }
      const sibling: DbConnection = { ...conn, database }
      if (!byKey.has(connKey(sibling))) byKey.set(connKey(sibling), sibling)
    }
  }
  return { conns: [...byKey.values()], gaps }
}
