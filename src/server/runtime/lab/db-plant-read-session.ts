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
 *   - a frame settles only whole: bytes past its sentinel, a raw NUL or invalid UTF-8 reject its query
 *     (`protocol_invalid`) and reset the slot, never a success first;
 *   - {@link drainReadSessions} ends the children of its scope and waits for their exit: every one before a fork's
 *     removal, the snapshot children alone (`snapshots`) where only a transaction's locks are in the way: the
 *     idle ordinary client holds none between statements, so it stays connected;
 *   - the executor's `lifetimeSignal` (the run's lifetime) kills every session at once and refuses new ones, so warm
 *     snapshot restores (`DROP DATABASE`) never race a live client;
 *   - a read snapshot (`SqlClient.readSnapshot`) holds one read-only transaction open across its statements on a SECOND
 *     child of its own (ordinary reads never land inside it), one snapshot at a time. Its statements are pinned to the
 *     child that opened it: once that child is gone they reject, never run on a fresh child outside the transaction.
 *
 * Every argv, frame and pinned wire (UTF-8, and UTC for Postgres) is the engine driver's (`db-engine/driver.ts`). Each
 * SQLite ladder rung has a session of its own, so a snapshot is a real transaction on all four. A session's sentinel (a
 * one-shot client's exit status) is what tells a whole answer from a cut one: every client stops at a failed statement,
 * so a query cut mid-stream never reaches its sentinel (`tests/lab-db-stream-kill-docker.test.ts`).
 *
 * Writes never ride a session (`plant`, `insertOwned`, sequence floors and deletes stay one-shot `exec`). A one-shot
 * client exits after each statement, so it can hold no transaction: a production executor without sessions says so
 * ({@link StartupOneShot}) and its `readSnapshot` is refused; only a {@link HermeticOneShot} test executor runs the
 * body over its one-shot reads. Every read still runs live SQL: nothing here caches an answer.
 */
import { randomBytes } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { addAbortListener } from 'node:events'
import type { TeardownHost } from '../../core/fx/run-scope.ts'
import type { DisposableChild } from '../disposable-handles.ts'
import { FORWARDER_CLOSE_GRACE_MS } from '../sandbox/container-supervisor-reaper.ts'
import { listSqliteFiles, runEngineArgv, spawnEngineArgv } from './container-engine-runner.ts'
import { type DbClientMode, DRIVERS, type ResolvedClient } from './db-engine/driver.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import type { SqliteAccess, SqliteClient } from './db-plant-sqlite-client.ts'
import { describeSqliteClientResolution, resolveSqliteClient } from './lab-db-discovery.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { settledWithin, untilAborted } from './until-aborted.ts'

/** Spawns admitted piped engine children for persistent read sessions, all reaped when `lifetimeSignal` aborts. */
interface PersistentSpawner {
  spawn(host: TeardownHost, argv: readonly string[]): DisposableChild
  readonly lifetimeSignal: AbortSignal
}

/** A production executor that holds no session (startup planting, fork freezes): its reads are one-shot. */
interface StartupOneShot {
  readonly kind: 'startup_one_shot'
}

/**
 * A test executor whose database nothing else writes, so its one-shot reads already are one snapshot. No production
 * module may declare it (`scripts/static-invariants/db-catalog-boundaries.mts`).
 */
interface HermeticOneShot {
  readonly kind: 'hermetic_one_shot'
}

type OneShotReads = StartupOneShot | HermeticOneShot

/** How an executor's reads travel: over persistent sessions, or one-shot, saying what a snapshot of them is. */
export type DbReadSessionSpawner = PersistentSpawner | OneShotReads

type ServerConnection = Exclude<DbConnection, { readonly engine: 'sqlite' }>

export type SqlRun = (sql: string, access: SqliteAccess, signal: AbortSignal) => Promise<string>

/** One connection's SQL client. */
export interface SqlClient {
  readonly run: SqlRun
  /** Runs `body` with every read it issues inside ONE read-only snapshot transaction (module doc); writes refuse. */
  readonly readSnapshot: <T>(signal: AbortSignal, body: (run: SqlRun) => Promise<T>) => Promise<T>
}

const teardownFailed = channel('lab.db_read_session.teardown_failed')
const strictFrames = channel('lab.db_read_session.strict_frames')
const sqliteTxSnapshots = channel('lab.db_read_session.sqlite_tx_snapshots')
const drainedBeforeReset = channel('lab.db_read_session.drained_before_reset')

/** The live lab executor: one-shot `exec` for every write, and persistent read sessions reaped at `lifetimeSignal`. */
export function createLabDbExecutor(
  env: NodeJS.ProcessEnv,
  lifetimeSignal: AbortSignal,
): DbPlantExecutor {
  return {
    run: (argv, signal) => runEngineArgv(argv, signal, 'lab', env),
    listSqliteFiles: (query, signal) => listSqliteFiles(query, signal, env),
    readSession: { spawn: (host, argv) => spawnEngineArgv(host, argv, 'lab', env), lifetimeSignal },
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
  /** Settles once the child exited and its pipes closed. */
  readonly closed: Promise<void>
  stderr: string
  active: { readonly job: Job; readonly frame: FrameReader } | null
}

/** What one more chunk made of a frame: still open, its strictly decoded body, or why it can never be one. */
type FrameRead =
  | { readonly kind: 'open' }
  | { readonly kind: 'whole'; readonly out: string }
  | { readonly kind: 'invalid'; readonly why: string }

/**
 * One query's stdout up to its sentinel line. Only the bytes that could still start the sentinel are searched again, so
 * a frame costs O(bytes) however it is chunked.
 */
class FrameReader {
  readonly #end: Buffer
  readonly #chunks: Buffer[] = []
  #size = 0
  /** The newest bytes a sentinel may start in; the leading newline stands for the start of the frame. */
  #tail: Buffer = Buffer.from('\n')

  constructor(sentinel: string) {
    this.#end = Buffer.from(`\n${sentinel}\n`)
  }

  push(chunk: Buffer): FrameRead {
    const window = Buffer.concat([this.#tail, chunk])
    const windowStart = this.#size - this.#tail.length
    this.#chunks.push(chunk)
    this.#size += chunk.length
    const at = window.indexOf(this.#end)
    if (at < 0) {
      this.#tail = window.subarray(Math.max(0, window.length - this.#end.length + 1))
      return { kind: 'open' }
    }
    const bodyEnd = windowStart + at + 1 // the newline before the sentinel is the body's own
    if (this.#size > bodyEnd + this.#end.length - 1)
      return { kind: 'invalid', why: 'unexpected stdout past the sentinel' }
    const body = Buffer.concat(this.#chunks).subarray(0, bodyEnd)
    if (body.includes(0)) return { kind: 'invalid', why: 'raw NUL byte' }
    try {
      const out = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(body)
      return { kind: 'whole', out }
    } catch (err) {
      return { kind: 'invalid', why: `not UTF-8 (${String(err)})` }
    }
  }
}

/** One session's child argv, how it takes a statement, and the statement opening its read-only snapshot. */
interface SessionWire {
  readonly argv: readonly string[]
  readonly engine: DbConnection['engine']
  readonly frame: (sql: string, sentinel: string) => string
  readonly openSnapshot: string
}

/** One connection's persistent read client: a FIFO queue over at most one live child (module doc). */
class ReadSession {
  readonly #queue: Job[] = []
  #live: Live | null = null
  /** Settles once every snapshot asked for so far has closed. */
  #snapshots: Promise<void> = Promise.resolve()
  readonly #wire: SessionWire
  readonly #spawner: PersistentSpawner
  /** Every child of the spawner still being reaped, awaited by {@link drainReadSessions}. */
  readonly #reaping: Set<Promise<void>>

  constructor(wire: SessionWire, spawner: PersistentSpawner, reaping: Set<Promise<void>>) {
    this.#wire = wire
    this.#spawner = spawner
    this.#reaping = reaping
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
      await this.query(this.#wire.openSnapshot, signal, pin)
      if (this.#wire.engine === 'sqlite') sqliteTxSnapshots.publish({ argv0: this.#wire.argv[0] })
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

  /** End the live child (if any), reject its in-flight query with `err`, and move on to the next queued query. */
  #fail(err: unknown, how: 'kill' | 'eof' = 'kill'): void {
    const live = this.#live
    if (live === null) return
    this.#live = null
    this.#reap(live, how)
    if (live.active !== null) this.#settle(live.active.job, { ok: false, err })
    this.#pump()
  }

  /** Tracked until the child is gone: a drain waits for it, and its failure is the drain's too. */
  #reap(live: Live, how: 'kill' | 'eof'): void {
    const reaped: Promise<void> = reap(live, how).finally(() => this.#reaping.delete(reaped))
    this.#reaping.add(reaped)
    reaped.catch((err: unknown) =>
      teardownFailed.publish({ argv0: this.#wire.argv[0], error: String(err) }),
    )
  }

  /** Reject every query, queued or in flight, and end the child (`#reaping` holds it until it is gone). */
  end(reason: unknown, how: 'kill' | 'eof'): void {
    for (const job of this.#queue.splice(0)) this.#settle(job, { ok: false, err: reason })
    this.#fail(reason, how)
  }

  #shutdown(): void {
    this.end(this.#spawner.lifetimeSignal.reason, 'kill')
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
    live.active = { job, frame: new FrameReader(sentinel) }
    live.stderr = ''
    live.dc.child.stdin?.write(this.#wire.frame(job.sql, sentinel))
  }

  #spawn(): Live {
    const stack = new AsyncDisposableStack()
    const dc = this.#spawner.spawn(stack, this.#wire.argv)
    const { child } = dc
    const closed = new Promise<void>(resolve => void child.once('close', () => resolve()))
    const live: Live = { dc, stack, closed, stderr: '', active: null }
    this.#live = live
    const failIfCurrent = (err: unknown): void =>
      void (this.#live === live ? this.#fail(err) : undefined)
    child.stdout?.on('data', (chunk: Buffer) => {
      if (this.#live === live) this.#read(live, chunk)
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

  /** Resolve the in-flight query once its frame is whole; an invalid frame or a stray idle byte resets the slot. */
  #read(live: Live, chunk: Buffer): void {
    const { active } = live
    if (active === null)
      return this.#fail(new Error('DB read session: unexpected stdout while idle'))
    const read = active.frame.push(chunk)
    switch (read.kind) {
      case 'open':
        return
      case 'invalid':
        return this.#fail(new Error(`DB read session: protocol_invalid: ${read.why}`))
      case 'whole':
        live.active = null
        strictFrames.publish({ argv0: this.#wire.argv[0] })
        this.#settle(active.job, { ok: true, out: read.out })
        return this.#pump()
      default:
        return assertNever(read)
    }
  }
}

/**
 * Settles once `live`'s child is gone. `eof` closes its stdin first and lets it exit: killing the engine CLI alone
 * would leave the client inside the container to notice later, with its connection still open.
 */
async function reap(live: Live, how: 'kill' | 'eof'): Promise<void> {
  if (how === 'eof') {
    live.dc.child.stdin?.end()
    await settledWithin(live.closed, FORWARDER_CLOSE_GRACE_MS)
  }
  await live.dc.killGroup('SIGKILL')
  await live.stack.disposeAsync()
}

/** `prior`, or a rejection the moment `signal` aborts. */
async function turn(prior: Promise<void>, signal: AbortSignal): Promise<void> {
  signal.throwIfAborted()
  const aborted = Promise.withResolvers<never>()
  using _unlisten = addAbortListener(signal, () => aborted.reject(signal.reason))
  await Promise.race([prior, aborted.promise])
}

type SessionUse = 'reads' | 'snapshots'

/** Which sessions a drain ends: every one, or those that may hold a transaction open. */
export type DrainScope = 'all' | 'snapshots'

/** One spawner's sessions, and every child of theirs still being reaped. */
interface SpawnerSessions {
  readonly sessions: Map<string, { readonly use: SessionUse; readonly session: ReadSession }>
  readonly reaping: Set<Promise<void>>
}

const sessionsBySpawner = new WeakMap<PersistentSpawner, SpawnerSessions>()

function sessionFor(wire: SessionWire, spawner: PersistentSpawner, use: SessionUse): ReadSession {
  assertSandboxRuleArgv(wire.argv, 'lab')
  let owned = sessionsBySpawner.get(spawner)
  if (owned === undefined) {
    const { sessions } = (owned = { sessions: new Map(), reaping: new Set() })
    sessionsBySpawner.set(spawner, owned)
    addAbortListener(spawner.lifetimeSignal, () => sessions.clear())
  }
  const key = [use, ...wire.argv].join('\0')
  const kept = owned.sessions.get(key)
  if (kept !== undefined) return kept.session
  const session = new ReadSession(wire, spawner, owned.reaping)
  if (!spawner.lifetimeSignal.aborted) owned.sessions.set(key, { use, session })
  return session
}

/**
 * Ends the read sessions of `executor` in `scope` and settles once each child is gone (rejects when one outlives its
 * kill): call it before resetting (`snapshots`) or removing (`all`) the databases they read. A query still running on
 * one is rejected; a later one spawns afresh.
 */
export async function drainReadSessions(
  executor: DbPlantExecutor,
  scope: DrainScope,
): Promise<void> {
  const spawner = executor.readSession
  if ('kind' in spawner) return
  const owned = sessionsBySpawner.get(spawner)
  if (owned === undefined) return
  const reason = new Error('DB read session: drained before its database is reset or removed')
  for (const { use, session } of owned.sessions.values())
    if (scope === 'all' || use === 'snapshots') session.end(reason, 'eof')
  const children = owned.reaping.size
  await Promise.all(owned.reaping)
  drainedBeforeReset.publish({ children })
}

/** Runs one statement through its own admitted client argv. */
function runOnce(
  conn: DbConnection,
  client: ResolvedClient,
  mode: DbClientMode,
  executor: DbPlantExecutor,
  signal: AbortSignal,
): Promise<string> {
  const argv = DRIVERS[conn.engine].wire.argv(conn, client, mode)
  assertSandboxRuleArgv(argv, 'lab')
  return executor.run(argv, signal)
}

/** What a snapshot over one-shot reads is: refused, unless nothing else writes the database. */
function oneShotSnapshot(reads: OneShotReads, oneShot: SqlRun): SqlClient['readSnapshot'] {
  switch (reads.kind) {
    case 'startup_one_shot': {
      const refusal = `DB read snapshot: ${reads.kind} executor holds no transaction`
      return () => Promise.reject(new Error(refusal))
    }
    case 'hermetic_one_shot':
      return (_signal, body) => body(oneShot)
    default:
      return assertNever(reads)
  }
}

/**
 * `conn`'s client with every `read` routed through a persistent session when `executor` can spawn one (module doc);
 * `write`s, and every call on an executor without sessions, are one-shot. A failed session read rejects like a failed
 * one-shot exec, so the SQLite client ladder still resolves the next rung when one is absent.
 */
function clientOver(
  conn: DbConnection,
  clientOf: (signal: AbortSignal) => Promise<ResolvedClient>,
  executor: DbPlantExecutor,
): SqlClient {
  const oneShot: SqlRun = async (sql, access, signal) =>
    runOnce(conn, await clientOf(signal), { kind: 'one_shot', access, sql }, executor, signal)
  const spawner = executor.readSession
  if ('kind' in spawner) return { run: oneShot, readSnapshot: oneShotSnapshot(spawner, oneShot) }
  const session = async (use: SessionUse, signal: AbortSignal): Promise<ReadSession> => {
    const { wire } = DRIVERS[conn.engine]
    const client = await clientOf(signal)
    const sessionWire: SessionWire = {
      argv: wire.argv(conn, client, { kind: 'session' }),
      engine: conn.engine,
      frame: (sql, sentinel) => wire.frame(client, sql, sentinel),
      openSnapshot: wire.openSnapshot,
    }
    return sessionFor(sessionWire, spawner, use)
  }
  return {
    run: async (sql, access, signal) =>
      access === 'read'
        ? (await session('reads', signal)).query(sql, signal)
        : oneShot(sql, access, signal),
    readSnapshot: async (signal, body) =>
      (await session('snapshots', signal)).snapshot(signal, body),
  }
}

/** Runs `sql` once through `conn`'s client ({@link createSqlClient}). */
export function sqlRunner(conn: DbConnection, executor: DbPlantExecutor): SqlRun {
  return createSqlClient(conn, executor).run
}

/**
 * One-shot reads of a Postgres server's OWN settings: no wire pin, since a client-set `TimeZone` / `client_encoding`
 * would hide the configured value in `pg_settings` (its `source` turns `client`), and a clone would start without it.
 */
export function pgServerSettingsRunner(conn: ServerConnection, executor: DbPlantExecutor): SqlRun {
  return async (sql, _access, signal) => {
    const client = await DRIVERS[conn.engine].wire.resolve(conn, executor, signal)
    return runOnce(conn, client, { kind: 'server_settings', sql }, executor, signal)
  }
}

/**
 * Where a SQLite port's search for its client stands. Until it settles (`fast_path` or `resolved`), one read probes and
 * concurrent reads wait on it, so parallel reads never resolve the client ladder several times.
 */
type SqliteSearch =
  /** No read has settled the client yet: the next one probes it. */
  | { readonly kind: 'unproven' }
  /** `done` settles, and never rejects, once the probing read has ended, its replay on another rung included. */
  | { readonly kind: 'probing'; readonly done: Promise<void> }
  /** The in-container `sqlite3` CLI answered; a later failure of it still resolves the ladder. */
  | { readonly kind: 'fast_path' }
  /** The ladder (`resolveSqliteClient`) named the client the port keeps. */
  | { readonly kind: 'resolved'; readonly client: SqlClient }

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/**
 * `conn`'s client: the statement runner and the read snapshots over the same client resolution. A SQLite `read` opens
 * the file read-only, so a misdetected or absent path is refused instead of created as an empty database. A failed
 * fast-path `sqlite3` exec is re-thrown verbatim when the ladder finds `sqlite3` present (a genuine SQL / file failure);
 * otherwise it is replayed once on the resolved rung, and with no rung available the port fails with the ladder's
 * `no_sqlite_client` diagnostic.
 */
export function createSqlClient(conn: DbConnection, executor: DbPlantExecutor): SqlClient {
  if (conn.engine !== 'sqlite') {
    const { wire } = DRIVERS[conn.engine]
    return clientOver(conn, signal => wire.resolve(conn, executor, signal), executor)
  }
  let search: SqliteSearch = { kind: 'unproven' }
  const rung = (client: SqliteClient): SqlClient =>
    clientOver(conn, () => Promise.resolve(client), executor)
  const cli = rung({ kind: 'sqlite3_cli' })
  const viaCli: SqlRun = async (sql, access, signal) => {
    try {
      const out = await cli.run(sql, access, signal)
      // Only the probe proves the CLI: a slower read must not undo a client resolved meanwhile.
      if (search.kind === 'probing') search = { kind: 'fast_path' }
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
      const client = present ? cli : rung(resolution.client)
      search = { kind: 'resolved', client }
      if (present) throw err
      return client.run(sql, access, signal)
    }
  }
  const run: SqlRun = async (sql, access, signal) => {
    while (search.kind === 'probing') await untilAborted(search.done, signal)
    switch (search.kind) {
      case 'unproven': {
        const probe = viaCli(sql, access, signal)
        // A probe that settled nothing (aborted, or no client found) lets the next waiter try.
        const ended = (): void => {
          if (search.kind === 'probing') search = { kind: 'unproven' }
        }
        search = { kind: 'probing', done: probe.then(ended, ended) }
        return probe
      }
      case 'fast_path':
        return viaCli(sql, access, signal)
      case 'resolved':
        return search.client.run(sql, access, signal)
      default:
        return assertNever(search)
    }
  }
  return {
    run,
    readSnapshot: async (signal, body) => {
      // One read settles which client the container has before a transaction is opened on it.
      if (search.kind === 'unproven' || search.kind === 'probing')
        await run('SELECT 1', 'read', signal)
      return (search.kind === 'resolved' ? search.client : cli).readSnapshot(signal, body)
    },
  }
}

function assertNever(value: never): never {
  throw new Error(`unreachable: ${JSON.stringify(value)}`)
}
