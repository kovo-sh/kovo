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
 *   - A Postgres older than 15 (no `STRATEGY`), a role without `CREATEDB`, or a live database other sessions hold open
 *     rejects with the engine's own error: the fork fails closed, the live database is never mutated.
 */
import { randomBytes } from 'node:crypto'
import { type DbConnection, type DbPlantExecutor, sqlRunner } from './db-plant.ts'
import { releasePersistentReadSessionsForDatabase } from './db-plant-read-session.ts'
import type { LabUniverseBackend, LabUniverseForkBackend } from './lab-runner-types.ts'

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

type PostgresBackend = Extract<LabUniverseBackend, { kind: 'postgres_template' }>

const quoteIdent = (name: string): string => `"${name.replaceAll('"', '""')}"`

/** A fresh host-minted database name (`[a-z0-9_]`, far below Postgres' 63-byte identifier limit). */
const mintDatabaseName = (prefix: 'kovo_s0' | 'kovo_fork'): string =>
  `${prefix}_${randomBytes(8).toString('hex')}`

function postgresTemplateForkSql(fork: string, template: string): string {
  return `CREATE DATABASE ${quoteIdent(fork)} WITH TEMPLATE ${quoteIdent(template)} STRATEGY = FILE_COPY`
}

function postgresDropForkSql(fork: string): string {
  return `DROP DATABASE IF EXISTS ${quoteIdent(fork)} WITH (FORCE)`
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
  return {
    backend: 'postgres_template',
    async freeze(signal) {
      // An idle persistent read client on the live database (any executor) would make the clone refuse it.
      await releasePersistentReadSessionsForDatabase(conn.container, conn.database)
      await statement(postgresTemplateForkSql(frozen, conn.database), signal)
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
