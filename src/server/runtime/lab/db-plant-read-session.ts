/**
 * DJ-DB-OWNERSHIP-PLANE G10: a persistent read-only DB client session per lab connection (`layer: runtime`,
 * `db-plant.ts` sibling). Each engine `exec` spawn costs ~1-1.5s of fixed engine/conmon startup on rootless Podman
 * (and concurrent execs into one container serialize inside its lock), so `read` statements ride ONE long-lived
 * `exec -i <ctr> <client>` whose stdin takes one framed query at a time:
 *
 *   - every query is followed by a fresh 128-bit random sentinel echo (`__KOVO_DB_READ_END_<32hex>__`); its stdout is
 *     the bytes strictly before that sentinel line, so no DB cell (or stale static marker) can forge a query boundary;
 *   - callers queue strictly FIFO, so concurrent reads (`Promise.all`) run back-to-back on the one child;
 *   - a queued caller's abort only dequeues it; an in-flight caller's abort, a child error / exit (SQL error with
 *     `ON_ERROR_STOP` / `-bail`, DB restart, missing CLI) or unexpected trailing bytes kill the child's process group
 *     and reset the slot, so no leftover byte ever reaches a later query; the next read spawns fresh;
 *   - the executor's `lifetimeSignal` (the run's lifetime) kills every session at once and refuses new ones, so warm
 *     snapshot restores (`DROP DATABASE`) never race a live client;
 *   - a read snapshot (`SqlClient.readSnapshot`) holds one read-only transaction open across its statements on a SECOND
 *     child of its own (ordinary reads never land inside it), one snapshot at a time. Its statements are pinned to the
 *     child that opened it: once that child is gone they reject, never run on a fresh child outside the transaction.
 *
 * Writes never ride a session (`plant`, `insertOwned`, sequence floors and deletes stay one-shot `exec`), and an
 * executor without `readSession` (hermetic `{ run }` stubs, fork / startup executors) keeps every read one-shot. A
 * one-shot client exits after each statement, so it can hold no transaction: its `readSnapshot` is consistent per
 * statement only (the live lab executor reaches that case only for a SQLite container without `sqlite3`). Every read still runs live SQL: nothing here caches an answer.
 */
import { randomBytes } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { addAbortListener } from 'node:events'
import type { TeardownHost } from '../../core/fx/run-scope.ts'
import type { DisposableChild } from '../disposable-handles.ts'
import { runEngineArgv, spawnEngineArgv } from './container-engine-runner.ts'
import type { DbClientAuth, DbConnection, DbPlantExecutor } from './db-plant.ts'
import type { SqliteAccess } from './db-plant-sqlite-client.ts'
import { serverClientBin } from './lab-db-mysql-client.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** Spawns admitted piped engine children for persistent read sessions, all reaped when `lifetimeSignal` aborts. */
export interface DbReadSessionSpawner {
  spawn(host: TeardownHost, argv: readonly string[]): DisposableChild
  readonly lifetimeSignal: AbortSignal
}

export type SqlRun = (sql: string, access: SqliteAccess, signal: AbortSignal) => Promise<string>

/** One connection's SQL client. */
export interface SqlClient {
  readonly run: SqlRun
  /** Runs `body` with every read it issues inside ONE read-only snapshot transaction (module doc); writes refuse. */
  readonly readSnapshot: <T>(signal: AbortSignal, body: (run: SqlRun) => Promise<T>) => Promise<T>
}

const teardownFailed = channel('lab.db_read_session.teardown_failed')

/** The live lab executor: one-shot `exec` for every write, and persistent read sessions reaped at `lifetimeSignal`. */
export function createLabDbExecutor(
  env: NodeJS.ProcessEnv,
  lifetimeSignal: AbortSignal,
): DbPlantExecutor {
  return {
    run: (argv, signal) => runEngineArgv(argv, signal, 'lab', env),
    readSession: { spawn: (host, argv) => spawnEngineArgv(host, argv, 'lab', env), lifetimeSignal },
  }
}

/** The `exec --env` pair carrying an explicit client password (none for container-local auth). */
export function authEnv(auth: DbClientAuth, envName: string): string[] {
  switch (auth.kind) {
    case 'container_local':
      return []
    case 'password_env':
      return ['--env', `${envName}=${auth.password}`]
    default:
      return assertNever(auth)
  }
}

/**
 * Engine-native interactive read client argv (no shell; SANDBOX-RULE admits `exec -i`); `clientBin` is the engine's
 * client binary (`sqlite3`; `serverClientBin`: `psql`, or the MySQL-family client the container ships).
 */
export function persistentReadArgv(conn: DbConnection, clientBin: string): string[] {
  switch (conn.engine) {
    case 'postgres':
      return [
        'exec',
        '-i',
        ...authEnv(conn.auth, 'PGPASSWORD'),
        conn.container,
        clientBin,
        '--no-psqlrc',
        '--quiet',
        '--tuples-only',
        '--no-align',
        '--set=ON_ERROR_STOP=1',
        `--username=${conn.user}`,
        `--dbname=${conn.database}`,
      ]
    case 'mysql':
    case 'mariadb':
      return [
        'exec',
        '-i',
        ...authEnv(conn.auth, 'MYSQL_PWD'),
        conn.container,
        clientBin,
        '--batch',
        '--raw',
        '--skip-column-names',
        '--unbuffered',
        `--user=${conn.user}`,
        `--database=${conn.database}`,
      ]
    case 'sqlite':
      return [
        'exec',
        '-i',
        conn.container,
        clientBin,
        '-batch',
        '-bail',
        '-noheader',
        '-readonly',
        conn.file,
      ]
    default:
      return assertNever(conn)
  }
}

/** `sql` without trailing whitespace / `;` (an empty `;;` statement is an error in the MySQL client). */
function trimStatementEnd(sql: string): string {
  let end = sql.length
  while (end > 0 && (sql[end - 1] === ';' || sql[end - 1]!.trim() === '')) end--
  return sql.slice(0, end)
}

/** One query frame: the statement on its own lines (a trailing `--` comment cannot eat `;`), then the sentinel echo. */
export function persistentReadFrame(
  engine: DbConnection['engine'],
  sql: string,
  sentinel: string,
): string {
  const stmt = `${trimStatementEnd(sql)}\n;\n`
  switch (engine) {
    case 'postgres':
      return `${stmt}\\echo ${sentinel}\n`
    case 'mysql':
    case 'mariadb':
      return `${stmt}SELECT '${sentinel}';\n`
    case 'sqlite':
      return `${stmt}.print ${sentinel}\n`
    default:
      return assertNever(engine)
  }
}

/**
 * The statement opening one read-only snapshot transaction: every later read sees the database as of one instant.
 * SQLite has no isolation syntax: any transaction on a `-readonly` connection is a snapshot from its first read on.
 */
export function snapshotOpenSql(engine: DbConnection['engine']): string {
  switch (engine) {
    case 'postgres':
      return 'BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY'
    case 'mysql':
    case 'mariadb':
      return (
        'SET TRANSACTION ISOLATION LEVEL REPEATABLE READ;\n' +
        'START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY'
      )
    case 'sqlite':
      return 'BEGIN'
    default:
      return assertNever(engine)
  }
}

const freshReadSentinel = (): string => `__KOVO_DB_READ_END_${randomBytes(16).toString('hex')}__`

/** A snapshot transaction's child: `null` until its opening statement is sent, then the only child it may use. */
interface Pin {
  live: Live | null
}

interface Job {
  readonly sql: string
  /** The snapshot transaction this statement belongs to (`null`: an ordinary read, any live child serves it). */
  readonly pin: Pin | null
  readonly signal: AbortSignal
  readonly resolve: (out: string) => void
  readonly reject: (err: unknown) => void
  readonly unlisten: Disposable
}

interface Live {
  readonly dc: DisposableChild
  readonly stack: AsyncDisposableStack
  stdout: Buffer
  stderr: string
  active: { readonly job: Job; readonly sentinel: Buffer } | null
}

/** One connection's persistent read client: a FIFO queue over at most one live child (module doc). */
class ReadSession {
  readonly #queue: Job[] = []
  #live: Live | null = null
  /** Settles once every snapshot asked for so far has closed. */
  #snapshots: Promise<void> = Promise.resolve()
  readonly #argv: readonly string[]
  readonly #engine: DbConnection['engine']
  readonly #spawner: DbReadSessionSpawner

  constructor(
    argv: readonly string[],
    engine: DbConnection['engine'],
    spawner: DbReadSessionSpawner,
  ) {
    this.#argv = argv
    this.#engine = engine
    this.#spawner = spawner
    addAbortListener(spawner.lifetimeSignal, () => this.#shutdown())
  }

  query(sql: string, signal: AbortSignal, pin: Pin | null = null): Promise<string> {
    const lifetime = this.#spawner.lifetimeSignal
    if (lifetime.aborted) return Promise.reject(lifetime.reason as unknown)
    if (signal.aborted) return Promise.reject(signal.reason as unknown)
    return new Promise<string>((resolve, reject) => {
      const job: Job = {
        sql,
        pin,
        signal,
        resolve,
        reject,
        unlisten: addAbortListener(signal, () => this.#abort(job)),
      }
      this.#queue.push(job)
      this.#pump()
    })
  }

  /** `body` over one read-only snapshot transaction: committed once it returns, rolled back once it throws. */
  async snapshot<T>(signal: AbortSignal, body: (run: SqlRun) => Promise<T>): Promise<T> {
    const prior = this.#snapshots
    const closed = Promise.withResolvers<void>()
    this.#snapshots = prior.then(() => closed.promise)
    try {
      await turn(prior, signal)
      const pin: Pin = { live: null }
      await this.query(snapshotOpenSql(this.#engine), signal, pin)
      let open = true
      const run: SqlRun = (sql, access, s) => {
        if (access !== 'read') return Promise.reject(new Error('DB read snapshot: write refused'))
        if (!open) return Promise.reject(new Error('DB read snapshot: already closed'))
        return this.query(sql, s, pin)
      }
      let end: 'COMMIT' | 'ROLLBACK' = 'ROLLBACK'
      try {
        const out = await body(run)
        end = 'COMMIT'
        return out
      } finally {
        open = false
        await this.#endSnapshot(end, pin, signal)
      }
    } finally {
      closed.resolve()
    }
  }

  /**
   * Ends the pinned transaction. A child that cannot end it (an aborted caller, a failed statement) is killed: the
   * engine rolls back on disconnect. Never throws: every read the body got already came from the one snapshot.
   */
  async #endSnapshot(end: 'COMMIT' | 'ROLLBACK', pin: Pin, signal: AbortSignal): Promise<void> {
    if (this.#live === null || this.#live !== pin.live) return
    try {
      await this.query(end, signal, pin)
    } catch (err) {
      if (this.#live === pin.live) this.#fail(err)
    }
  }

  #settle(job: Job, outcome: { ok: true; out: string } | { ok: false; err: unknown }): void {
    job.unlisten[Symbol.dispose]()
    if (outcome.ok) job.resolve(outcome.out)
    else job.reject(outcome.err)
  }

  #abort(job: Job): void {
    const at = this.#queue.indexOf(job)
    if (at >= 0) {
      this.#queue.splice(at, 1)
      return this.#settle(job, { ok: false, err: job.signal.reason })
    }
    if (this.#live?.active?.job === job) this.#fail(job.signal.reason)
  }

  /** Kill the live child (if any), reject its in-flight query with `err`, and move on to the next queued query. */
  #fail(err: unknown): void {
    const live = this.#live
    if (live === null) return
    this.#live = null
    this.#kill(live)
    if (live.active !== null) this.#settle(live.active.job, { ok: false, err })
    this.#pump()
  }

  #kill(live: Live): void {
    reap(live).catch((err: unknown) =>
      teardownFailed.publish({ argv0: this.#argv[0], error: String(err) }),
    )
  }

  #shutdown(): void {
    const reason = this.#spawner.lifetimeSignal.reason as unknown
    for (const job of this.#queue.splice(0)) this.#settle(job, { ok: false, err: reason })
    this.#fail(reason)
  }

  #pump(): void {
    if (this.#live?.active != null) return
    const job = this.#queue.shift()
    if (job === undefined) return
    if (this.#spawner.lifetimeSignal.aborted)
      return this.#settle(job, { ok: false, err: this.#spawner.lifetimeSignal.reason })
    let live = this.#live
    if (job.pin !== null && job.pin.live !== null && job.pin.live !== live) {
      const err = new Error('DB read snapshot: its transaction was lost with its client')
      this.#settle(job, { ok: false, err })
      return this.#pump()
    }
    if (live === null) {
      try {
        live = this.#spawn()
      } catch (err) {
        this.#settle(job, { ok: false, err })
        return this.#pump()
      }
    }
    if (job.pin !== null) job.pin.live = live
    const sentinel = freshReadSentinel()
    live.active = { job, sentinel: Buffer.from(sentinel) }
    live.stderr = ''
    live.dc.child.stdin?.write(persistentReadFrame(this.#engine, job.sql, sentinel))
  }

  #spawn(): Live {
    const stack = new AsyncDisposableStack()
    const dc = this.#spawner.spawn(stack, this.#argv)
    const live: Live = { dc, stack, stdout: Buffer.alloc(0), stderr: '', active: null }
    this.#live = live
    const { child } = dc
    const failIfCurrent = (err: unknown): void =>
      void (this.#live === live ? this.#fail(err) : undefined)
    child.stdout?.on('data', (chunk: Buffer) => {
      if (this.#live !== live) return
      live.stdout = Buffer.concat([live.stdout, chunk])
      this.#drain(live)
    })
    child.stderr?.on('data', (chunk: Buffer) => void (live.stderr += chunk.toString('utf8')))
    child.stdin?.on('error', err =>
      failIfCurrent(new Error(`DB read session stdin: ${err.message}`, { cause: err })),
    )
    child.on('error', err =>
      failIfCurrent(new Error(`DB read session: ${err.message}`, { cause: err })),
    )
    child.on('close', (code, sig) =>
      failIfCurrent(
        new Error(
          `DB read session exited (${code ?? sig ?? 'unknown'}): ${live.stderr.trim() || '<no stderr>'}`,
        ),
      ),
    )
    return live
  }

  /** Resolve the in-flight query once its sentinel line arrives; any stray byte (idle or past it) resets the slot. */
  #drain(live: Live): void {
    const active = live.active
    if (active === null)
      return this.#fail(new Error('DB read session: unexpected stdout while idle'))
    const { sentinel } = active
    const lineEnd = sentinel.length + 1
    const startsWith =
      live.stdout.length >= lineEnd &&
      live.stdout.subarray(0, sentinel.length).equals(sentinel) &&
      live.stdout[sentinel.length] === 0x0a
    const mid = startsWith ? -1 : live.stdout.indexOf(Buffer.from(`\n${sentinel.toString()}\n`))
    if (!startsWith && mid < 0) return
    const bodyEnd = startsWith ? 0 : mid + 1
    const out = live.stdout.subarray(0, bodyEnd).toString('utf8')
    const rest = live.stdout.subarray(bodyEnd + lineEnd)
    live.stdout = Buffer.alloc(0)
    live.active = null
    this.#settle(active.job, { ok: true, out })
    if (rest.length > 0)
      return this.#fail(new Error('DB read session: unexpected stdout past the sentinel'))
    this.#pump()
  }
}

const reap = (live: Live): Promise<void> =>
  live.dc.killGroup('SIGKILL').then(() => live.stack.disposeAsync())

/** `prior`, or a rejection the moment `signal` aborts. */
async function turn(prior: Promise<void>, signal: AbortSignal): Promise<void> {
  signal.throwIfAborted()
  const aborted = Promise.withResolvers<never>()
  using _unlisten = addAbortListener(signal, () => aborted.reject(signal.reason))
  await Promise.race([prior, aborted.promise])
}

const sessionsByExecutor = new WeakMap<DbReadSessionSpawner, Map<string, ReadSession>>()

function sessionFor(
  conn: DbConnection,
  clientBin: string,
  spawner: DbReadSessionSpawner,
  use: 'reads' | 'snapshots',
): ReadSession {
  const argv = persistentReadArgv(conn, clientBin)
  assertSandboxRuleArgv(argv, 'lab')
  let sessions = sessionsByExecutor.get(spawner)
  if (sessions === undefined) {
    sessions = new Map()
    sessionsByExecutor.set(spawner, sessions)
    const owned = sessions
    addAbortListener(spawner.lifetimeSignal, () => owned.clear())
  }
  const key = [use, ...argv].join('\0')
  let session = sessions.get(key)
  if (session === undefined) {
    session = new ReadSession(argv, conn.engine, spawner)
    if (!spawner.lifetimeSignal.aborted) {
      sessions.set(key, session)
    }
  }
  return session
}

/**
 * The client of `oneShot` with every `read` routed through `conn`'s persistent session when `executor` can spawn one (module doc);
 * `write`s, and every call on an executor without `readSession`, stay on `oneShot`. For SQLite, wrap only the
 * `sqlite3` CLI rung: a failed session read rejects like a failed one-shot exec, so the caller's client ladder still
 * resolves `python3` / `node` / the helper when `sqlite3` is absent.
 */
export function createPersistentReadClient(
  conn: DbConnection,
  executor: DbPlantExecutor,
  oneShot: SqlRun,
): SqlClient {
  const spawner = executor.readSession
  if (spawner === undefined) return { run: oneShot, readSnapshot: (_signal, body) => body(oneShot) }
  const clientBin = (signal: AbortSignal): Promise<string> =>
    conn.engine === 'sqlite' ? Promise.resolve('sqlite3') : serverClientBin(conn, executor, signal)
  return {
    run: async (sql, access, signal) =>
      access === 'read'
        ? sessionFor(conn, await clientBin(signal), spawner, 'reads').query(sql, signal)
        : oneShot(sql, access, signal),
    readSnapshot: async (signal, body) =>
      sessionFor(conn, await clientBin(signal), spawner, 'snapshots').snapshot(signal, body),
  }
}

function assertNever(value: never): never {
  throw new Error(`unreachable: ${JSON.stringify(value)}`)
}
