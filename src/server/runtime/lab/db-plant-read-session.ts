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
 *   - `releasePersistentReadSessionsForDatabase` lets a template clone of `(container, database)` (Postgres refuses
 *     `CREATE DATABASE ... WITH TEMPLATE` while any session sits on the template) wait for every session on that
 *     database, across executors, to go idle, then reaps its child; the next read respawns lazily.
 *
 * Writes never ride a session (`plant`, `insertOwned`, sequence floors and deletes stay one-shot `exec`), and an
 * executor without `readSession` (hermetic `{ run }` stubs, fork / startup executors) keeps every read one-shot. Every
 * read still runs live SQL: nothing here caches an answer.
 */
import { randomBytes } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { addAbortListener } from 'node:events'
import type { TeardownHost } from '../../core/fx/run-scope.ts'
import type { DisposableChild } from '../disposable-handles.ts'
import { runEngineArgv, spawnEngineArgv } from './container-engine-runner.ts'
import type { DbClientAuth, DbConnection, DbPlantExecutor } from './db-plant.ts'
import type { SqliteAccess } from './db-plant-sqlite-client.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** Spawns admitted piped engine children for persistent read sessions, all reaped when `lifetimeSignal` aborts. */
export interface DbReadSessionSpawner {
  spawn(host: TeardownHost, argv: readonly string[]): DisposableChild
  readonly lifetimeSignal: AbortSignal
}

type Runner = (sql: string, access: SqliteAccess, signal: AbortSignal) => Promise<string>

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

/** Engine-native interactive read client argv (no shell; SANDBOX-RULE admits `exec -i`). */
export function persistentReadArgv(conn: DbConnection): string[] {
  switch (conn.engine) {
    case 'postgres':
      return [
        'exec',
        '-i',
        ...authEnv(conn.auth, 'PGPASSWORD'),
        conn.container,
        'psql',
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
        conn.engine,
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
        'sqlite3',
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

const freshReadSentinel = (): string => `__KOVO_DB_READ_END_${randomBytes(16).toString('hex')}__`

interface Job {
  readonly sql: string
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
  readonly #argv: readonly string[]
  readonly #engine: DbConnection['engine']
  readonly #spawner: DbReadSessionSpawner
  readonly #idleWaiters: (() => void)[] = []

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

  query(sql: string, signal: AbortSignal): Promise<string> {
    const lifetime = this.#spawner.lifetimeSignal
    if (lifetime.aborted) return Promise.reject(lifetime.reason as unknown)
    if (signal.aborted) return Promise.reject(signal.reason as unknown)
    return new Promise<string>((resolve, reject) => {
      const job: Job = {
        sql,
        signal,
        resolve,
        reject,
        unlisten: addAbortListener(signal, () => this.#abort(job)),
      }
      this.#queue.push(job)
      this.#pump()
    })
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

  /**
   * Wait until no query is queued or in flight, then reap the idle child (awaiting its process group's exit) and
   * reset the slot, so the client's DB connection is gone when this resolves. A failed reap rejects (fail closed).
   */
  async release(): Promise<void> {
    while (this.#live?.active != null || this.#queue.length > 0)
      await new Promise<void>(resolve => this.#idleWaiters.push(resolve))
    const live = this.#live
    if (live === null) return
    this.#live = null
    await reap(live)
  }

  #notifyIdle(): void {
    for (const wake of this.#idleWaiters.splice(0)) wake()
  }

  #shutdown(): void {
    const reason = this.#spawner.lifetimeSignal.reason as unknown
    for (const job of this.#queue.splice(0)) this.#settle(job, { ok: false, err: reason })
    this.#fail(reason)
    this.#notifyIdle()
  }

  #pump(): void {
    if (this.#live?.active != null) return
    const job = this.#queue.shift()
    if (job === undefined) return this.#notifyIdle()
    if (this.#spawner.lifetimeSignal.aborted)
      return this.#settle(job, { ok: false, err: this.#spawner.lifetimeSignal.reason })
    let live = this.#live
    if (live === null) {
      try {
        live = this.#spawn()
      } catch (err) {
        this.#settle(job, { ok: false, err })
        return this.#pump()
      }
    }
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

const sessionsByExecutor = new WeakMap<DbReadSessionSpawner, Map<string, ReadSession>>()

/** Every live session by the database it connects to, across executors; each leaves at its executor's lifetime end. */
const sessionsByDatabase = new Map<string, Set<ReadSession>>()

function databaseKey(conn: DbConnection): string {
  switch (conn.engine) {
    case 'postgres':
    case 'mysql':
    case 'mariadb':
      return `${conn.container}\0${conn.database}`
    case 'sqlite':
      return `${conn.container}\0${conn.file}`
    default:
      return assertNever(conn)
  }
}

function registerByDatabase(key: string, session: ReadSession, lifetime: AbortSignal): void {
  let sessions = sessionsByDatabase.get(key)
  if (sessions === undefined) {
    sessions = new Set()
    sessionsByDatabase.set(key, sessions)
  }
  sessions.add(session)
  const owned = sessions
  addAbortListener(lifetime, () => {
    owned.delete(session)
    if (owned.size === 0 && sessionsByDatabase.get(key) === owned) sessionsByDatabase.delete(key)
  })
}

/**
 * Wait for, then reap, every persistent read session (any executor) connected to `database` in `container`, so a
 * template clone of it never meets an idle client connection; later reads on those sessions respawn lazily.
 */
export async function releasePersistentReadSessionsForDatabase(
  container: string,
  database: string,
): Promise<void> {
  const sessions = sessionsByDatabase.get(`${container}\0${database}`)
  if (sessions === undefined) return
  await Promise.all([...sessions].map(session => session.release()))
}

function sessionFor(conn: DbConnection, spawner: DbReadSessionSpawner): ReadSession {
  const argv = persistentReadArgv(conn)
  assertSandboxRuleArgv(argv, 'lab')
  let sessions = sessionsByExecutor.get(spawner)
  if (sessions === undefined) {
    sessions = new Map()
    sessionsByExecutor.set(spawner, sessions)
    const owned = sessions
    addAbortListener(spawner.lifetimeSignal, () => owned.clear())
  }
  const key = argv.join('\0')
  let session = sessions.get(key)
  if (session === undefined) {
    session = new ReadSession(argv, conn.engine, spawner)
    if (!spawner.lifetimeSignal.aborted) {
      sessions.set(key, session)
      registerByDatabase(databaseKey(conn), session, spawner.lifetimeSignal)
    }
  }
  return session
}

/**
 * `oneShot` with every `read` routed through `conn`'s persistent session when `executor` can spawn one (module doc);
 * `write`s, and every call on an executor without `readSession`, stay on `oneShot`. For SQLite, wrap only the
 * `sqlite3` CLI rung: a failed session read rejects like a failed one-shot exec, so the caller's client ladder still
 * resolves `python3` / `node` / the helper when `sqlite3` is absent.
 */
export function createPersistentReadRunner(
  conn: DbConnection,
  executor: DbPlantExecutor,
  oneShot: Runner,
): Runner {
  const spawner = executor.readSession
  if (spawner === undefined) return oneShot
  return (sql, access, signal) =>
    access === 'read' ? sessionFor(conn, spawner).query(sql, signal) : oneShot(sql, access, signal)
}

function assertNever(value: never): never {
  throw new Error(`unreachable: ${JSON.stringify(value)}`)
}
