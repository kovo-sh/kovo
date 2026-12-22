/**
 * Postgres template fork / teardown of a lab DB universe (`layer: runtime`, `db-plant.ts` sibling, sandbox-lab only).
 *
 *   - `freeze` clones the run's live database once into a frozen baseline `S_0`
 *     (`CREATE DATABASE <s0> WITH TEMPLATE <live> STRATEGY = FILE_COPY`) and closes it to connections, so no session
 *     can ever hold it open and block a clone. Every fork is then cloned from `S_0`, never from the live database: all
 *     forks start identical whatever the app writes later, and the live database is read only once.
 *   - `mint` clones `S_0` into a fresh `kovo_fork_<16hex>` database on the same server; `drop` removes a fork with
 *     `DROP DATABASE IF EXISTS <fork> WITH (FORCE)` (idempotent, terminates the fork's own sessions only).
 *   - Every statement rides the DB plant's own engine runner (`sqlRunner`): one `psql` exec argv admitted by
 *     `assertSandboxRuleArgv` (role `lab`) inside the DB container, on the server's maintenance database (Postgres
 *     refuses to clone a template any session, including the cloning one, is connected to). Database names are
 *     host-minted or the connection's own, always double-quoted; no caller string is spliced into SQL.
 *   - Before the live clone, every persistent read session this process holds on the live database is reaped (it
 *     respawns lazily on the next read), so the run's own idle `psql` client never blocks the clone.
 *   - A live database the app's own pool holds open refuses the template clone (SQLSTATE `55006`, "is being accessed
 *     by other users"). `freeze` then copies it without touching any live session: an empty `S_0` from `template0`
 *     owned by the live database's owner (`pg_get_userbyid(datdba)`), populated from one MVCC `pg_dump` snapshot
 *     (non-blocking; owners and privileges kept, as `FILE_COPY` keeps them) written to a container-local file and replayed by `psql --file` (separate admitted exec argvs, never a shell),
 *     then closed to connections. Any failure on that path drops `S_0` (`WITH (FORCE)`) and removes the dump file, on
 *     a teardown signal that outlives a cancelled caller, so it fails closed exactly like the fast path.
 *   - A Postgres older than 15 (no `STRATEGY`) or a role without `CREATEDB` rejects with the engine's own error: the
 *     fork fails closed, the live database is never mutated.
 */
import { randomBytes } from 'node:crypto'
import { type DbConnection, type DbPlantExecutor, sqlRunner } from './db-plant.ts'
import { authEnv, releasePersistentReadSessionsForDatabase } from './db-plant-read-session.ts'
import type { LabUniverseBackend, LabUniverseForkBackend } from './lab-runner-types.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/**
 * The engine-level fork primitive one run's warm pool drives (`lab-universe-pool.ts`). `nextForkId` is synchronous so
 * the pool records a fork's id BEFORE its mint starts and teardown drops it even when the mint is interrupted.
 */
export interface LabUniverseForker {
  readonly backend: LabUniverseForkBackend
  freeze(signal: AbortSignal): Promise<void>
  nextForkId(): string
  mint(forkId: string, signal: AbortSignal): Promise<DbConnection>
  drop(forkId: string, signal: AbortSignal): Promise<void>
  dropFrozen(signal: AbortSignal): Promise<void>
}

/** A never-aborted signal: teardown of a failed or cancelled freeze must run to completion. */
const TEARDOWN_SIGNAL = new AbortController().signal

type PostgresBackend = Extract<LabUniverseBackend, { kind: 'postgres_template' }>

const quoteIdent = (name: string): string => `"${name.replaceAll('"', '""')}"`
const quoteLiteral = (value: string): string => `'${value.replaceAll("'", "''")}'`

/** A fresh host-minted database name (`[a-z0-9_]`, far below Postgres' 63-byte identifier limit). */
const mintDatabaseName = (prefix: 'kovo_s0' | 'kovo_fork'): string =>
  `${prefix}_${randomBytes(8).toString('hex')}`

function postgresTemplateForkSql(fork: string, template: string): string {
  return `CREATE DATABASE ${quoteIdent(fork)} WITH TEMPLATE ${quoteIdent(template)} STRATEGY = FILE_COPY`
}

function postgresDropForkSql(fork: string): string {
  return `DROP DATABASE IF EXISTS ${quoteIdent(fork)} WITH (FORCE)`
}

/** Postgres' own `55006 object_in_use` text for a template other sessions hold open (psql prints no SQLSTATE). */
const isTemplateInUse = (err: unknown): boolean =>
  err instanceof Error &&
  (err.message.includes('55006') || err.message.includes('is being accessed by other users'))

type PostgresConn = PostgresBackend['conn']

/** `pg_dump` / `psql --file` / `rm` argv for the dump fallback: one admitted `exec` each, no shell, no stdin. */
function dumpFallbackArgv(conn: PostgresConn, frozen: string, dumpFile: string) {
  const client = (tool: 'pg_dump' | 'psql', database: string, ...rest: string[]): string[] => [
    'exec',
    ...authEnv(conn.auth, 'PGPASSWORD'),
    conn.container,
    tool,
    `--username=${conn.user}`,
    `--dbname=${database}`,
    ...rest,
  ]
  return {
    // Owners and ACLs ride the dump as `FILE_COPY` keeps them: a role unable to restore them fails the freeze closed.
    dump: client('pg_dump', conn.database, `--file=${dumpFile}`),
    restore: client(
      'psql',
      frozen,
      '--no-psqlrc',
      '--quiet',
      '--set=ON_ERROR_STOP=1',
      `--file=${dumpFile}`,
    ),
    remove: ['exec', conn.container, 'rm', '-f', '--', dumpFile],
  }
}

/** Template fork / teardown over `backend.conn`'s server; statements run on its maintenance database. */
export function createPostgresTemplateForker(backend: PostgresBackend): LabUniverseForker {
  const { conn, exec } = backend
  // The cloning session must not sit on the template it clones: an app living in `postgres` is cloned from `template1`.
  const maintenance = { ...conn, database: conn.database === 'postgres' ? 'template1' : 'postgres' }
  const run = sqlRunner(maintenance, exec satisfies DbPlantExecutor)
  const statement = async (sql: string, signal: AbortSignal): Promise<void> => {
    await run(sql, 'write', signal)
  }
  const frozen = mintDatabaseName('kovo_s0')
  const argv = async (args: string[], signal: AbortSignal): Promise<void> => {
    assertSandboxRuleArgv(args, 'lab')
    await exec.run(args, signal)
  }
  /** The `55006` path: an MVCC snapshot copy of the live database that never touches or terminates its sessions. */
  const freezeByDump = async (signal: AbortSignal): Promise<void> => {
    const steps = dumpFallbackArgv(conn, frozen, `/tmp/${frozen}.sql`)
    try {
      // `S_0` gets the live database's owner, as `FILE_COPY` keeps it: a superuser-owned copy denies the app role.
      // One-shot exec (`write` access), so no persistent session lingers on the maintenance database.
      const owner = (
        await run(
          `SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = ${quoteLiteral(conn.database)}`,
          'write',
          signal,
        )
      ).trim()
      const ownerClause = owner === '' ? '' : ` OWNER ${quoteIdent(owner)}`
      await statement(
        `CREATE DATABASE ${quoteIdent(frozen)} WITH TEMPLATE template0${ownerClause}`,
        signal,
      )
      await argv(steps.dump, signal)
      await argv(steps.restore, signal)
      await argv(steps.remove, signal)
      await statement(`ALTER DATABASE ${quoteIdent(frozen)} WITH ALLOW_CONNECTIONS false`, signal)
    } catch (err) {
      // Cleanup outlives the caller's signal: a cancelled freeze still drops `S_0` and removes its dump file.
      const cleanup = await Promise.allSettled([
        statement(postgresDropForkSql(frozen), TEARDOWN_SIGNAL),
        argv(steps.remove, TEARDOWN_SIGNAL),
      ])
      const failed = cleanup.flatMap(r => (r.status === 'rejected' ? [r.reason] : []))
      if (failed.length > 0)
        throw new AggregateError(
          [err, ...failed],
          `postgres S_0 dump fallback and its cleanup both failed`,
        )
      throw err
    }
  }
  return {
    backend: 'postgres_template',
    async freeze(signal) {
      // An idle persistent read client on the live database (any executor) would make the clone refuse it.
      await releasePersistentReadSessionsForDatabase(conn.container, conn.database)
      try {
        await statement(postgresTemplateForkSql(frozen, conn.database), signal)
      } catch (err) {
        if (!isTemplateInUse(err)) throw err
        return freezeByDump(signal)
      }
      await statement(`ALTER DATABASE ${quoteIdent(frozen)} WITH ALLOW_CONNECTIONS false`, signal)
    },
    nextForkId: () => mintDatabaseName('kovo_fork'),
    async mint(forkId, signal) {
      await statement(postgresTemplateForkSql(forkId, frozen), signal)
      return { ...conn, database: forkId }
    },
    drop: (forkId, signal) => statement(postgresDropForkSql(forkId), signal),
    dropFrozen: signal => statement(postgresDropForkSql(frozen), signal),
  }
}
