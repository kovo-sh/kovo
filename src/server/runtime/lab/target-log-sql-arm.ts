/**
 * Arming and restoring a live DB server's own statement log (`layer: runtime`, `target-log-reader.ts`'s SQL channel):
 *   - Postgres `ALTER SYSTEM SET log_statement = 'all'` + `pg_reload_conf()`, read from the DB container's stderr;
 *   - MySQL / MariaDB `SET GLOBAL log_output = 'TABLE'` + `general_log = ON`, read from `mysql.general_log`.
 * The restore owed is ledgered on disk (`target-log-arm-ledger.ts`) BEFORE the arm statement runs. `dispose()` waits for
 * every arm still in flight, then restores each server; after a crash the next process does it from the ledger, at
 * startup ({@link recoverSqlLogArms}) or before it arms the same server, also when that server's container was recreated
 * on the same data since (`target-log-data-storage.ts`).
 *
 * An arm is one run-level step under its own deadline: a read that gives up waiting never leaves it half known.
 */
import { TARGET_LOG_READ_TIMEOUT_MS } from '../../core/budgets/run-safety-budgets-lab.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import {
  inspectContainerMeta,
  redactSecrets,
  resolveAdminDbConnection,
  serverConnection,
  shortId,
} from './lab-db-anchor.ts'
import { resolveMysqlFamilyBin } from './lab-db-mysql-client.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import {
  adoptSqlLogArm,
  claimSqlLogArm,
  fullContainerId,
  markSqlLogArmed,
  releaseSqlLogArm,
  scanSqlLogArms,
  type OrphanedSqlLogArm,
  type SqlLogArm,
  type SqlLogArmClaim,
  yieldSqlLogArm,
} from './target-log-arm-ledger.ts'
import {
  owedMysqlRestoreSql,
  parsePriorMysqlGeneralLog,
  parsePriorPgLogStatement,
  pgHoldsKovoArm,
  PRIOR_MYSQL_GENERAL_LOG_SQL,
  PRIOR_PG_LOG_STATEMENT_SQL,
  restoreMysqlGeneralLogSql,
  restorePgLogStatementSql,
} from './target-log-prior-state.ts'
import {
  readDataStorage,
  removedContainerData,
  sameDataStorage,
  type DataStorage,
} from './target-log-data-storage.ts'
import { untilAborted } from './until-aborted.ts'

export type SqlServerConn = Extract<
  DbConnection,
  { readonly engine: 'postgres' | 'mysql' | 'mariadb' }
>

/** An armed server: the admin login its log is read through, and when it was armed. */
export interface ArmedSqlLog {
  readonly conn: SqlServerConn
  readonly armedAtNs: bigint
}

export type SqlLogArmOutcome =
  | { readonly kind: 'armed'; readonly log: ArmedSqlLog }
  | { readonly kind: 'unavailable'; readonly reason: string }

const run = (
  exec: DbPlantExecutor,
  argv: readonly string[],
  signal: AbortSignal,
): Promise<string> => {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
}

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

function authEnv(conn: SqlServerConn, envName: string): string[] {
  return conn.auth.kind === 'password_env' ? ['--env', `${envName}=${conn.auth.password}`] : []
}

/** `psql` running `command`; its first command silences this session's own statement log. */
function psqlArgv(conn: SqlServerConn, command: string): string[] {
  return [
    ...['exec', ...authEnv(conn, 'PGPASSWORD'), '--env', 'PGAPPNAME=kovo', conn.container],
    ...['psql', '--no-psqlrc', '--quiet', '--tuples-only', '--no-align', '--set=ON_ERROR_STOP=1'],
    ...[`--username=${conn.user}`, `--dbname=${conn.database}`],
    ...["--command=SET log_statement = 'none'", `--command=${command}`],
  ]
}

/**
 * The MySQL / MariaDB client (`resolveMysqlFamilyBin`: the binary the container ships) running `sql` with this session's
 * general log off (Kovo's own reads never log).
 */
export async function mysqlArgv(
  exec: DbPlantExecutor,
  conn: SqlServerConn,
  sql: string,
  signal: AbortSignal,
): Promise<string[]> {
  const family = conn.engine === 'mariadb' ? 'mariadb' : 'mysql'
  return [
    ...['exec', ...authEnv(conn, 'MYSQL_PWD'), conn.container],
    await resolveMysqlFamilyBin(exec, conn.container, family, 'client', signal),
    ...['--batch', '--raw', '--skip-column-names'],
    ...[`--user=${conn.user}`, `--database=${conn.database}`],
    `--execute=SET SESSION sql_log_off = 1; ${sql}`,
  ]
}

/** One server's statements, each run through its own client as `conn`. */
const sqlOf =
  (exec: DbPlantExecutor, conn: SqlServerConn, signal: AbortSignal) =>
  async (sql: string): Promise<string> =>
    run(
      exec,
      conn.engine === 'postgres' ? psqlArgv(conn, sql) : await mysqlArgv(exec, conn, sql, signal),
      signal,
    )

/** The owed restore of `conn`'s server as it is now, or why it must not be armed. */
async function readPrior(
  sql: (sql: string) => Promise<string>,
  engine: SqlServerConn['engine'],
  containerId: string,
  storage: DataStorage,
): Promise<SqlLogArm | { readonly refused: string }> {
  const phase = 'arming'
  if (engine === 'postgres') {
    const collector = (await sql('SHOW logging_collector')).trim().split('\n').at(-1)?.trim()
    if (collector !== 'off') return { refused: 'postgres_logging_collector_on' }
    const prior = parsePriorPgLogStatement(await sql(PRIOR_PG_LOG_STATEMENT_SQL))
    if (prior === null) return { refused: 'postgres_log_settings_unreadable' }
    return { engine, containerId, storage, phase, prior }
  }
  const prior = parsePriorMysqlGeneralLog(await sql(PRIOR_MYSQL_GENERAL_LOG_SQL))
  if (prior === null) return { refused: 'mysql_log_settings_unreadable' }
  return { engine, containerId, storage, phase, prior }
}

/** Put back a server this process armed (`arming`: its arm statement failed, so what it owes is read back first). */
async function restoreOwn(sql: (sql: string) => Promise<string>, arm: SqlLogArm): Promise<void> {
  if (arm.engine === 'postgres') {
    await sql(restorePgLogStatementSql(arm.prior))
    await sql('SELECT pg_reload_conf()')
  } else if (arm.phase === 'armed') await sql(restoreMysqlGeneralLogSql(arm.prior))
  else await restoreOwed(sql, arm)
}

/** Put back a server whose arm is not known to stand: only what it still holds of Kovo's. */
async function restoreOwed(sql: (sql: string) => Promise<string>, arm: SqlLogArm): Promise<void> {
  if (arm.engine === 'postgres') {
    const current = parsePriorPgLogStatement(await sql(PRIOR_PG_LOG_STATEMENT_SQL))
    if (current === null) throw new Error('its log_statement system setting is unreadable')
    if (pgHoldsKovoArm(current)) await sql(restorePgLogStatementSql(arm.prior))
    // Also when the file is already right: the dead process may never have reached its reload.
    await sql('SELECT pg_reload_conf()')
    return
  }
  const current = parsePriorMysqlGeneralLog(await sql(PRIOR_MYSQL_GENERAL_LOG_SQL))
  if (current === null) throw new Error('its general_log settings are unreadable')
  const owed = owedMysqlRestoreSql({ prior: arm.prior, current, armed: arm.phase === 'armed' })
  if (owed !== null) await sql(owed)
}

/**
 * Restore an orphaned arm's server through `conn` and drop its ledger file; `false`: another process took it over. A
 * restore that fails is given up again: held by this live process, no later pass would retry it.
 */
async function recoverOrphan(
  exec: DbPlantExecutor,
  stateDir: string,
  orphan: OrphanedSqlLogArm,
  conn: SqlServerConn,
  signal: AbortSignal,
): Promise<boolean> {
  const claim = adoptSqlLogArm(stateDir, orphan)
  if (claim === null) return false
  try {
    await restoreOwed(sqlOf(exec, conn, signal), claim.arm)
    releaseSqlLogArm(claim)
  } catch (err) {
    yieldSqlLogArm(stateDir, claim)
    throw err
  }
  return true
}

/** The admin login of `containerId`, which serves an orphaned arm's data, from its own image env (the ledger has none). */
async function orphanLogin(
  exec: DbPlantExecutor,
  engine: SqlLogArm['engine'],
  containerId: string,
  signal: AbortSignal,
): Promise<SqlServerConn> {
  const meta = await inspectContainerMeta(exec, containerId, signal)
  if (meta === null) throw new Error('its container cannot be inspected')
  const server = await serverConnection(meta, engine, exec, signal)
  if (server.kind !== 'connection' && server.kind !== 'catalog_login')
    throw new Error(`its login is not attested (${server.kind})`)
  if (server.conn.engine === 'sqlite') throw new Error('its login names no server')
  const admin = await resolveAdminDbConnection(server.conn, exec, signal)
  if (admin.kind === 'refused') throw new Error(`its admin login is refused: ${admin.detail}`)
  return admin.conn
}

/** Restore the orphan's server through container `id`, once that container is known to serve the orphan's data. */
async function recoverThrough(
  exec: DbPlantExecutor,
  stateDir: string,
  orphan: OrphanedSqlLogArm,
  id: string,
  signal: AbortSignal,
): Promise<void> {
  const { engine, containerId, storage } = orphan.arm
  const conn = await orphanLogin(exec, engine, id, signal)
  try {
    if (id !== containerId) {
      const sql = sqlOf(exec, conn, signal)
      const served = await readDataStorage(exec, { container: id, engine, sql, signal })
      if (!sameDataStorage(served, storage)) throw new Error('it serves another data directory')
    }
    await recoverOrphan(exec, stateDir, orphan, conn, signal)
  } catch (err) {
    throw new Error(redactSecrets(errText(err), [conn]), { cause: err })
  }
}

/** Restore one orphan through its own container, or through the one recreated on its data (module doc). */
async function recoverAtStartup(
  exec: DbPlantExecutor,
  stateDir: string,
  orphan: OrphanedSqlLogArm,
  signal: AbortSignal,
): Promise<void> {
  const { containerId, storage } = orphan.arm
  const known = (await run(exec, ['ps', '--all', '--quiet', '--no-trunc'], signal)).split('\n')
  if (known.some(id => id.trim() === containerId))
    return recoverThrough(exec, stateDir, orphan, containerId, signal)
  const data = await removedContainerData(exec, storage, signal)
  if (data.kind === 'gone') {
    const gone = adoptSqlLogArm(stateDir, orphan)
    if (gone !== null) releaseSqlLogArm(gone)
    return
  }
  const failures: string[] = []
  for (const id of data.mountedBy)
    try {
      return await recoverThrough(exec, stateDir, orphan, id, signal)
    } catch (err) {
      failures.push(`${shortId(id)}: ${errText(err)}`)
    }
  const why = failures.length === 0 ? 'no running container is known to serve its data' : ''
  throw new Error(`its container was removed; ${why}${failures.join('; ')}`)
}

/**
 * Startup recovery: restore every server a dead process left armed. A server that cannot be restored now (stopped,
 * unreachable, its container removed while its data lives on) stays ledgered for the next startup and is named in a
 * warning; one whose data is gone with its container is dropped. No ledger, no engine call.
 */
export async function recoverSqlLogArms(exec: DbPlantExecutor, stateDir: string): Promise<void> {
  const { orphaned, refused } = scanSqlLogArms(stateDir)
  if (refused.length > 0)
    console.warn(`[lab] refused DB query-log arm record(s): ${refused.join(', ')}`)
  for (const orphan of orphaned)
    try {
      const signal = AbortSignal.timeout(TARGET_LOG_READ_TIMEOUT_MS)
      await recoverAtStartup(exec, stateDir, orphan, signal)
    } catch (err) {
      console.warn(
        `[lab] DB query log of ${shortId(orphan.arm.containerId)} is still armed by a dead process: ${errText(err)}`,
      )
    }
}

/** What `dispose()` owes one DB server (set before its arm statement runs). */
interface OwedRestore {
  readonly conn: SqlServerConn
  claim: SqlLogArmClaim
}

export interface SqlLogArms {
  /** `conn`'s server with its statement log armed (once per reader), or why it is not; `signal` ends only the wait. */
  arm(conn: SqlServerConn, signal: AbortSignal): Promise<SqlLogArmOutcome>
  /** Whether `conn`'s server is already armed. */
  isArmed(conn: SqlServerConn): boolean
  /** Waits for every arm in flight, then restores each server (idempotent; a failed restore is retried by the next call). */
  dispose(): Promise<void>
}

const unavailable = (reason: string): SqlLogArmOutcome => ({ kind: 'unavailable', reason })

/** One reader's statement-log arms (module doc), ledgered under `stateDir`. */
export function createSqlLogArms(exec: DbPlantExecutor, stateDir: string): SqlLogArms {
  const arms = new Map<string, Promise<SqlLogArmOutcome>>()
  const armed = new Set<string>()
  const owed = new Map<string, OwedRestore>()
  let disposed = false

  const start = async (conn: SqlServerConn): Promise<SqlLogArmOutcome> => {
    const signal = AbortSignal.timeout(TARGET_LOG_READ_TIMEOUT_MS)
    const admin = await resolveAdminDbConnection(conn, exec, signal)
    if (admin.kind === 'refused') return unavailable('db_admin_login_refused')
    const idArgv = ['inspect', '--type', 'container', '--format', '{{.Id}}', conn.container]
    const containerId = fullContainerId.parse((await run(exec, idArgv, signal)).trim())
    const sql = sqlOf(exec, admin.conn, signal)
    const at = { container: containerId, engine: conn.engine, sql, signal }
    const storage = await readDataStorage(exec, at)
    const { orphaned, live, refused } = scanSqlLogArms(stateDir)
    if (refused.length > 0) return unavailable('query_log_ledger_untrusted')
    // The same server: this container, or one it was recreated from on the same data.
    const isThisServer = (held: SqlLogArm): boolean =>
      held.containerId === containerId || sameDataStorage(held.storage, storage)
    if (live.some(isThisServer)) return unavailable('query_log_armed_elsewhere')
    for (const orphan of orphaned.filter(o => isThisServer(o.arm)))
      try {
        if (!(await recoverOrphan(exec, stateDir, orphan, admin.conn, signal)))
          return unavailable('query_log_armed_elsewhere')
      } catch (err) {
        const detail = redactSecrets(errText(err), [admin.conn])
        console.warn(`[lab] DB query log of ${shortId(containerId)} not restored: ${detail}`)
        return unavailable('query_log_recovery_failed')
      }
    const prior = await readPrior(sql, conn.engine, containerId, storage)
    if ('refused' in prior) return unavailable(prior.refused)
    let claim: SqlLogArmClaim | null
    try {
      claim = claimSqlLogArm(stateDir, prior)
    } catch (err) {
      // Without its ledger entry an arm would not survive a crash: the server is left alone.
      console.warn(`[lab] DB query log not armed, its ledger is unwritable: ${errText(err)}`)
      return unavailable('query_log_ledger_unwritable')
    }
    if (claim === null) return unavailable('query_log_armed_elsewhere')
    const restore: OwedRestore = { conn: admin.conn, claim }
    owed.set(conn.container, restore)
    const armedAtNs = BigInt(Date.now()) * 1_000_000n
    try {
      if (conn.engine === 'postgres') {
        await sql("ALTER SYSTEM SET log_statement = 'all'")
        await sql('SELECT pg_reload_conf()')
      } else await sql("SET GLOBAL log_output = 'TABLE'; SET GLOBAL general_log = 'ON'")
      restore.claim = markSqlLogArmed(stateDir, claim)
    } catch {
      return unavailable('query_log_arm_failed')
    }
    armed.add(conn.container)
    return { kind: 'armed', log: { conn: admin.conn, armedAtNs } }
  }

  const arm = (conn: SqlServerConn, signal: AbortSignal): Promise<SqlLogArmOutcome> => {
    const key = conn.container
    let arming = arms.get(key)
    if (arming === undefined) {
      if (disposed) return Promise.resolve(unavailable('target_log_reader_disposed'))
      arming = start(conn)
      arms.set(key, arming)
      // An arm that never touched the server may be tried again; a failed one stays unavailable until disposed.
      const settle = (): void => {
        if (!owed.has(key)) arms.delete(key)
      }
      arming.then(settle, settle)
    }
    return untilAborted(arming, signal)
  }

  const restoreAll = async (): Promise<void> => {
    await Promise.allSettled(arms.values())
    const failures: unknown[] = []
    for (const [container, { conn, claim }] of [...owed]) {
      try {
        const signal = AbortSignal.timeout(TARGET_LOG_READ_TIMEOUT_MS)
        await restoreOwn(sqlOf(exec, conn, signal), claim.arm)
        releaseSqlLogArm(claim)
        owed.delete(container)
        armed.delete(container)
        arms.delete(container)
      } catch (err) {
        failures.push(err)
      }
    }
    if (failures.length > 0)
      throw new AggregateError(
        failures,
        `target log reader: ${failures.length} DB query-log restore(s) failed`,
      )
  }
  let restoring: Promise<void> | null = null
  const dispose = (): Promise<void> => {
    disposed = true
    restoring ??= restoreAll().finally(() => (restoring = null))
    return restoring
  }
  return { arm, isArmed: conn => armed.has(conn.container), dispose }
}
