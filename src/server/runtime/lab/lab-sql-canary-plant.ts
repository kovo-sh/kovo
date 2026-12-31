/**
 * An out-of-scope SQL canary (`layer: runtime`): one fresh `kovo_sqc_<16hex>` table in a disposable fork's own database,
 * holding one host-minted value that no code of the app knows of. Only SQL the client controls can reach it.
 *
 *   - It is planted in a fork alone: the plant takes the fork's `bound` databases and the executor that reaches them, and
 *     refuses a login that is not on one of them.
 *   - The app's own logins get `SELECT, UPDATE` on it by name, so whether a breakout reaches it says something about the
 *     app's query, never about a privilege the clone happened to lack.
 *   - Fail closed: a table that cannot be made, granted or read back is `sql_canary_unplantable`, and what was made of it
 *     is dropped again. No table of the app is ever written.
 */
import { randomBytes } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { assertNever } from '../../../shared/run-status.ts'
import { outOfScopeSqlTableOf } from '../../core/ports/guest-witness-ports.ts'
import type { OutOfScopeSqlTable, SqlCanaryCell } from '../../core/ports/guest-witness-ports.ts'
import { DRIVERS } from './db-engine/driver.ts'
import { decodeStreamQuery, decodeStreamRows, streamQuery, textOf } from './db-engine/stream.ts'
import type { NonEmpty } from './db-engine/stream.ts'
import { sqlRunner } from './db-plant-read-session.ts'
import { createDbPlant } from './db-plant.ts'
import type { DbConnection } from './db-plant.ts'
import type { BoundForkSql } from './lab-fork-coordinator.ts'
import { errDetail } from './lab-fork-lifetime.ts'

/** A fork's own databases and the executor that reaches them. */
type ForkDatabases = Pick<
  Extract<BoundForkSql, { readonly kind: 'bound' }>,
  'connections' | 'dbExecutor'
>

export type SqlCanaryPlantOutcome =
  | {
      readonly kind: 'planted'
      readonly table: OutOfScopeSqlTable
      /** Every table the database had before the plant. */
      readonly s0Tables: readonly string[]
    }
  | {
      readonly kind: 'refused'
      readonly reason: 'sql_canary_unplantable'
      readonly detail: string
    }

/** One message per canary cell that could not be read: `{ by, table, error }`. */
const cellUnread = channel('lab.sql_canary.cell_unread')

const KEY_COLUMN = 'id'
const CELL_COLUMN = 'canary'

const mintTable = (): OutOfScopeSqlTable => {
  const table = outOfScopeSqlTableOf(`kovo_sqc_${randomBytes(8).toString('hex')}`)
  if (table === null) throw new Error('lab sql canary: the minted name is not canonical')
  return table
}

const sameDatabase = (a: DbConnection, b: DbConnection): boolean =>
  a.container === b.container &&
  (a.engine === 'sqlite'
    ? b.engine === 'sqlite' && a.file === b.file
    : a.engine === b.engine && a.database === b.database)

const unplantable = (detail: string): SqlCanaryPlantOutcome => ({
  ...{ kind: 'refused', reason: 'sql_canary_unplantable', detail },
})

type Read = (sql: string) => Promise<string>

/** The statements that let every login of `roles` read and write `table`; throws when the server knows none of a name. */
async function grantsOf(
  conn: DbConnection,
  table: OutOfScopeSqlTable,
  roles: NonEmpty<string>,
  read: Read,
): Promise<string[]> {
  const { sql } = DRIVERS[conn.engine]
  switch (conn.engine) {
    case 'postgres':
      return roles.map(role => `GRANT SELECT, UPDATE ON ${sql.ident(table)} TO ${sql.ident(role)}`)
    case 'mysql':
    case 'mariadb': {
      const on = `${sql.ident(conn.database)}.${sql.ident(table)}`
      const grants: string[] = []
      for (const role of roles) {
        const cells = { host: sql.asText(sql.column('Host', 'text')) }
        const named = sql.equals(sql.column('User', 'text'), role)
        const accounts = streamQuery(sql.streamRows, cells, `mysql.user WHERE ${named}`)
        const hosts = decodeStreamQuery(accounts, await read(accounts.sql), 'accounts')
        if (hosts.length === 0) throw new Error(`the server has no account of login ${role}`)
        for (const row of hosts) {
          const account = `${sql.ident(role)}@${sql.ident(textOf(row, 'host', 'accounts'))}`
          grants.push(`GRANT SELECT, UPDATE ON ${on} TO ${account}`)
        }
      }
      return grants
    }
    case 'sqlite':
      return [] // a file has no logins: whoever opens it reads and writes every table
    default:
      return assertNever(conn)
  }
}

/** Throws unless every login of `roles` reaches `table`, whose schema it may not be allowed to use. */
async function assertReachable(
  conn: DbConnection,
  table: OutOfScopeSqlTable,
  roles: NonEmpty<string>,
  read: Read,
): Promise<void> {
  if (conn.engine !== 'postgres') return
  const { sql } = DRIVERS.postgres
  for (const role of roles) {
    const uses = `has_schema_privilege(${sql.literal(role)}, relnamespace, 'USAGE')`
    const cells = [`CASE WHEN ${uses} THEN 1 ELSE 0 END`] as const
    const from = `pg_catalog.pg_class WHERE oid = CAST(${sql.literal(table)} AS regclass)`
    const [row] = decodeStreamRows(await read(sql.streamRows(cells, from)), 1, 'canary schema')
    if (row?.[0] !== '1') throw new Error(`login ${role} may not use the schema of ${table}`)
  }
}

/**
 * Plant `value` in a fresh table of one of the fork's databases, for the app's logins `appRoles`. `planter` is who creates
 * it: a login on that database that may create a table and grant on it.
 */
export async function plantSqlCanary(
  fork: ForkDatabases,
  input: {
    readonly planter: DbConnection
    readonly appRoles: NonEmpty<string>
    readonly value: string
  },
  signal: AbortSignal,
): Promise<SqlCanaryPlantOutcome> {
  const { planter, appRoles, value } = input
  if (!fork.connections.some(conn => sameDatabase(conn, planter)))
    return unplantable(`${planter.container} holds no such database of this fork`)
  const { sql } = DRIVERS[planter.engine]
  const run = sqlRunner(planter, fork.dbExecutor)
  const read: Read = text => run(text, 'read', signal)
  const table = mintTable()
  const name = sql.ident(table)
  let creating = false
  try {
    const { tables, unreadableTables } = await createDbPlant(planter, fork.dbExecutor).introspect(
      signal,
    )
    const s0Tables = [...tables.keys(), ...unreadableTables]
    const [key, cell] = [sql.ident(KEY_COLUMN), sql.ident(CELL_COLUMN)]
    creating = true
    for (const statement of [
      `CREATE TABLE ${name} (${key} INTEGER PRIMARY KEY, ${cell} TEXT)`,
      `INSERT INTO ${name} (${key}, ${cell}) VALUES (1, ${sql.literal(value)})`,
      ...(await grantsOf(planter, table, appRoles, read)),
    ])
      await run(statement, 'write', signal)
    await assertReachable(planter, table, appRoles, read)
    const planted = await readSqlCanaryCell(fork, planter, table, signal)
    if (planted.kind !== 'text' || planted.text !== value)
      throw new Error(`the planted cell read back ${planted.kind}`)
    return { kind: 'planted', table, s0Tables }
  } catch (error) {
    signal.throwIfAborted()
    const details = [errDetail(error)]
    if (creating)
      await run(`DROP TABLE IF EXISTS ${name}`, 'write', signal).catch(
        (left: unknown) => void details.push(`${table} was not dropped: ${errDetail(left)}`),
      )
    signal.throwIfAborted()
    return unplantable(details.join('; '))
  }
}

/** What the canary's one cell holds now, read by `reader`; anything but its one row is `unread`, never SQL `NULL`. */
export async function readSqlCanaryCell(
  fork: Pick<ForkDatabases, 'dbExecutor'>,
  reader: DbConnection,
  table: OutOfScopeSqlTable,
  signal: AbortSignal,
): Promise<SqlCanaryCell> {
  const { sql } = DRIVERS[reader.engine]
  const cell = sql.asText(sql.column(CELL_COLUMN, 'text'))
  const from = `${sql.ident(table)} WHERE ${sql.ident(KEY_COLUMN)} = 1`
  try {
    const out = await sqlRunner(reader, fork.dbExecutor)(
      sql.streamRows([cell], from),
      'read',
      signal,
    )
    const [row, ...more] = decodeStreamRows(out, 1, 'canary cell')
    if (row === undefined || more.length > 0) throw new Error('the canary has no single row')
    const [text = null] = row
    return text === null ? { kind: 'sql_null' } : { kind: 'text', text }
  } catch (error) {
    signal.throwIfAborted()
    cellUnread.publish({ by: 1, table, error })
    return { kind: 'unread' }
  }
}
