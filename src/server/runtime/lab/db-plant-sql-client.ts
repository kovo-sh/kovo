/**
 * The SQL client of the lab DB plant port (`db-plant.ts`): the structured engine `exec` argv per engine, admitted by
 * `assertSandboxRuleArgv` (role `lab`) before the executor sees it, and the SQLite client ladder's one-time resolution.
 */
import {
  authEnv,
  createPersistentReadClient,
  PG_WIRE_PINS,
  type SqlClient,
  type SqlRun,
} from './db-plant-read-session.ts'
import { type SqliteAccess, type SqliteClient, sqliteClientArgv } from './db-plant-sqlite-client.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { describeSqliteClientResolution, resolveSqliteClient } from './lab-db-discovery.ts'
import { MYSQL_WIRE_PIN, serverClientBin } from './lab-db-mysql-client.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { untilAborted } from './until-aborted.ts'

type ServerConnection = Exclude<DbConnection, { readonly engine: 'sqlite' }>

/**
 * The structured server-engine argv running `sql` once inside the DB container (no shell, no host network). `pgPins`:
 * the client's session settings (`PG_WIRE_PINS`, or none for {@link pgServerSettingsRunner}).
 */
function engineArgv(
  conn: ServerConnection,
  sql: string,
  bin: string,
  pgPins: readonly string[],
): string[] {
  switch (conn.engine) {
    case 'postgres':
      return [
        'exec',
        ...authEnv(conn.auth, 'PGPASSWORD'),
        ...pgPins,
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
        MYSQL_WIRE_PIN,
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
  | { readonly kind: 'resolved'; readonly client: SqlClient }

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

/**
 * One-shot reads of a Postgres server's OWN settings: no wire pin, since a client-set `TimeZone` / `client_encoding`
 * would hide the configured value in `pg_settings` (its `source` turns `client`), and a clone would start without it.
 */
export function pgServerSettingsRunner(conn: ServerConnection, executor: DbPlantExecutor): SqlRun {
  return async (sql, _access, signal) => {
    const argv = engineArgv(conn, sql, await serverClientBin(conn, executor, signal), [])
    assertSandboxRuleArgv(argv, 'lab')
    return executor.run(argv, signal)
  }
}

/** `conn`'s client: the statement runner (`sqlRunner`) and the read snapshots over the same client resolution. */
export function createSqlClient(conn: DbConnection, executor: DbPlantExecutor): SqlClient {
  const exec = (argv: string[], signal: AbortSignal): Promise<string> => {
    assertSandboxRuleArgv(argv, 'lab')
    return executor.run(argv, signal)
  }
  if (conn.engine !== 'sqlite')
    return createPersistentReadClient({ kind: 'server', conn }, executor, async (sql, _a, signal) =>
      exec(
        engineArgv(conn, sql, await serverClientBin(conn, executor, signal), PG_WIRE_PINS),
        signal,
      ),
    )
  let ladder: SqliteLadderState = { kind: 'fast_path' }
  // Until one fast-path exec succeeds or the ladder resolves, ONE exec probes the client and concurrent execs wait on
  // it, so parallel reads never resolve the ladder several times.
  let fastPathProven = false
  let probing: Promise<void> | null = null
  const clientOver = (client: SqliteClient): SqlClient =>
    createPersistentReadClient({ kind: 'sqlite', conn, client }, executor, (sql, access, signal) =>
      exec(sqliteClientArgv(conn, client, sql, access), signal),
    )
  const cli = clientOver({ kind: 'sqlite3_cli' })
  const once = async (sql: string, access: SqliteAccess, signal: AbortSignal): Promise<string> => {
    if (ladder.kind === 'resolved') return ladder.client.run(sql, access, signal)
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
      const present = resolution.client.kind === 'sqlite3_cli'
      const client = present ? cli : clientOver(resolution.client)
      ladder = { kind: 'resolved', client }
      if (present) throw err
      return client.run(sql, access, signal)
    }
  }
  const settled = (): boolean => fastPathProven || ladder.kind === 'resolved'
  const run: SqlRun = async (sql, access, signal) => {
    while (!settled() && probing !== null) await untilAborted(probing, signal)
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
      return (ladder.kind === 'resolved' ? ladder.client : cli).readSnapshot(signal, body)
    },
  }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled DbPlant variant ${JSON.stringify(value)}`)
}
