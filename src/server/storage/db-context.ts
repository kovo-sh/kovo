/**
 * W1-B storage primitive: the single authoritative SQLite transaction context.
 *
 * `DbContext` owns transaction nesting for one `DatabaseSync` connection:
 *
 *  - `read(fn)` hands `fn` a `DbReader`. It opens no transaction; inside an active `write()` it sees
 *    that transaction's uncommitted state (same connection), otherwise SQLite autocommit snapshots.
 *  - `write(fn)` runs `fn` inside `BEGIN IMMEDIATE` (or `DEFERRED` / `EXCLUSIVE`) and `COMMIT`s, or
 *    `ROLLBACK`s and rethrows when `fn` (or `COMMIT`) throws. A nested `write()` becomes a
 *    `SAVEPOINT sp_<depth>` that is released on success and rolled back on throw (the outer
 *    transaction survives a caught inner failure).
 *  - `write(fn, { durable: true })` returns once the commit is on the disk. Every other commit is only in SQLite's log in memory of
 *    the system (`synchronous = NORMAL`), so a power cut soon after can take it back.
 *  - `forceAtCommit()` forces the log once the outermost COMMIT is through, before any hook runs and before `write()` returns. It is
 *    for a write that matters inside a transaction of somebody else (the end of a scan): SQLite takes no other `synchronous` there.
 *    The log is one sequence, so everything committed before is on the disk too. `forceAtCommit(files)` runs `files` just before that
 *    COMMIT: it forces the files that the committed rows name, so nobody can read the rows without them.
 *  - `afterCommit(fn)` (also on `DbTx`) queues a post-commit hook on the innermost frame. Hooks run in
 *    FIFO order strictly after the outermost `COMMIT` succeeds (committed state is visible to them);
 *    a rolled-back frame or savepoint discards its hooks. Outside a transaction the hook runs
 *    inline (there is nothing left to commit) and any error propagates to the caller unchanged.
 *  - Post-COMMIT hook failures are isolated: committed state is never undone, every remaining hook
 *    still runs, and each failure is reported through `DbContextOptions.reportError` (default:
 *    `console.warn`). `write()` still returns the committed result.
 *
 * `StoreSession.transaction` / `afterCommit` and the OOB relay repository both route through this
 * primitive, so there is exactly one BEGIN/SAVEPOINT/COMMIT implementation in the storage layer.
 */
import type { DatabaseSync } from 'node:sqlite'
import { SQLITE_BUSY_RETRY_DEADLINE_MS } from '../core/budgets/run-safety-budgets-bounds.ts'
import { forceFileSync } from '../core/fs/durable-file.ts'
import { isSqliteBusyResultCode } from '../core/result/stage-result.ts'

/** SQLite transaction lock behavior for the outermost `write()`. */
export type DbWriteBehavior = 'deferred' | 'immediate' | 'exclusive'

/** Read-only view handed to `DbContext.read` callbacks. */
export interface DbReader {
  readonly client: DatabaseSync
}

/** Write handle handed to `DbContext.write` callbacks. */
export interface DbTx extends DbReader {
  /** 1 inside the outermost transaction, `n > 1` inside the `(n - 1)`th nested savepoint. */
  readonly depth: number
  /** Queue `fn` to run after the outermost COMMIT succeeds (dropped on rollback). */
  afterCommit(fn: () => void): void
}

/** Failure phases reported without hiding committed state or the original error. */
export type DbContextErrorPhase = 'afterCommit' | 'rollback'

export interface DbWriteOptions {
  behavior?: DbWriteBehavior
  busyDeadlineMs?: number
  durable?: boolean
}

export interface DbContextOptions {
  /** Runs before the outermost BEGIN (e.g. flush queued writes so ordering is preserved). */
  beforeOuterBegin?: () => void
  /** Sink for isolated `afterCommit` hook failures and failed rollbacks (default: `console.warn`). */
  reportError?: (phase: DbContextErrorPhase, error: unknown) => void
  /** Default outermost BEGIN/COMMIT busy-retry deadline for `write` (default {@link SQLITE_BUSY_RETRY_DEADLINE_MS}). */
  busyDeadlineMs?: number | undefined
}

/** What one open transaction / savepoint asked for once it is committed. */
interface CommitFrame {
  readonly hooks: Array<() => void>
  /** Not empty: the log is forced after the COMMIT, and each of these has forced its files before it. */
  readonly force: Array<() => void>
}

const busyRetrySleepBuffer = new Int32Array(new SharedArrayBuffer(4))

/**
 * Synchronous SQLite BUSY retry wrapper bounded by ONE overall monotonic deadline per call
 * (default {@link SQLITE_BUSY_RETRY_DEADLINE_MS}; `deadlineMs: 0` = a single attempt). Backoff sleeps never
 * extend past the deadline; the last BUSY error is rethrown once the budget is spent.
 */
export function withBusyRetry<T>(fn: () => T, options: { deadlineMs?: number | undefined } = {}): T {
  const requested = options.deadlineMs ?? SQLITE_BUSY_RETRY_DEADLINE_MS
  const deadlineMs = Number.isFinite(requested) ? Math.max(0, requested) : SQLITE_BUSY_RETRY_DEADLINE_MS
  const startedAt = performance.now()
  let attempt = 0
  for (;;) {
    const attemptStartedAt = performance.now()
    try {
      return fn()
    } catch (error) {
      if (!isSqliteBusyResultCode(error)) throw error
      attempt += 1
      const now = performance.now()
      const elapsedMs = now - startedAt
      const delayMs = Math.min(100, 5 * attempt)
      if (elapsedMs + delayMs + (now - attemptStartedAt) > deadlineMs) throw error
      // Atomics.wait throws on runtimes that forbid blocking the thread (e.g. a browser main thread):
      // retrying immediately is still bounded by the deadline check above, so the sleep is best-effort.
      try { Atomics.wait(busyRetrySleepBuffer, 0, 0, delayMs) } catch { /* sleep unavailable: retry without backoff */ }
    }
  }
}

function defaultReportError(phase: DbContextErrorPhase, error: unknown): void {
  const message = error instanceof Error ? error.message : String(error)
  console.warn(`[kovo] db-context ${phase} failed: ${message}`)
}

export class DbContext implements DbTx {
  readonly client: DatabaseSync
  private readonly beforeOuterBegin: (() => void) | undefined
  private readonly reportError: (phase: DbContextErrorPhase, error: unknown) => void
  private readonly busyDeadlineMs: number
  /** One frame per open transaction / savepoint (innermost last). */
  private readonly frames: CommitFrame[] = []
  /** SQLite's log beside the database file; `null` for a database in memory. */
  readonly logFile: string | null

  constructor(client: DatabaseSync, options: DbContextOptions = {}) {
    this.client = client
    const file = client.location()
    this.logFile = file === null ? null : `${file}-wal`
    this.beforeOuterBegin = options.beforeOuterBegin
    this.reportError = options.reportError ?? defaultReportError
    this.busyDeadlineMs = options.busyDeadlineMs ?? SQLITE_BUSY_RETRY_DEADLINE_MS
  }

  /** Current nesting depth (0 = no open transaction). */
  get depth(): number {
    return this.frames.length
  }

  read<T>(fn: (reader: DbReader) => T): T {
    return fn(this)
  }

  /**
   * `busyDeadlineMs` bounds the outermost BEGIN and COMMIT busy retries (default: the context's `busyDeadlineMs`;
   * `0` = one attempt for callers that requeue on BUSY themselves). Ignored for nested savepoints.
   * `durable`: for what somebody is told is saved, or whose old copy goes next. It throws in a nested write, which cannot promise it.
   */
  write<T>(fn: (tx: DbTx) => T, options: DbWriteOptions = {}): T {
    if (this.frames.length > 0) {
      if (options.durable) throw new Error('Only the outermost transaction can be durable.')
      return this.writeSavepoint(fn)
    }
    this.beforeOuterBegin?.()
    if (!options.durable) return this.writeOuter(fn, options)
    // SQLite takes this setting between transactions only.
    const before = this.client.prepare('PRAGMA synchronous').get() as { synchronous: number }
    this.client.exec('PRAGMA synchronous = FULL')
    try {
      return this.writeOuter(fn, options)
    } finally {
      this.client.exec(`PRAGMA synchronous = ${before.synchronous}`)
    }
  }

  private writeOuter<T>(fn: (tx: DbTx) => T, options: DbWriteOptions): T {
    const busy = { deadlineMs: options.busyDeadlineMs ?? this.busyDeadlineMs }
    withBusyRetry(() => this.begin(options.behavior ?? 'immediate'), busy)
    const frame: CommitFrame = { hooks: [], force: [] }
    this.frames.push(frame)
    let result: T
    const refused: unknown[] = []
    try {
      result = fn(this)
      for (const force of frame.force) {
        try {
          force()
        } catch (error) {
          refused.push(error) // the commit stays, as when the log is refused
        }
      }
      withBusyRetry(() => this.client.exec('COMMIT'), busy)
    } catch (error) {
      this.frames.pop()
      this.rollbackOuter()
      throw error
    }
    this.frames.pop()
    try {
      if (frame.force.length > 0) this.forceLog()
      if (refused.length > 0) throw refused[0]
    } finally {
      // Committed either way: whoever waits for this commit still hears of it.
      this.runHooks(frame.hooks)
    }
    return result
  }

  /**
   * What the open transaction commits is on the disk before `write()` returns; outside one, what is committed is now.
   * `files` forces what the rows name, before anybody can read them.
   */
  forceAtCommit(files: () => void = () => undefined): void {
    const frame = this.frames.at(-1)
    if (frame) {
      frame.force.push(files)
      return
    }
    files()
    this.forceLog()
  }

  /** A disk that refuses throws, although the commit stays: nobody is to be told that it lasts. */
  private forceLog(): void {
    if (this.logFile !== null) forceFileSync(this.logFile)
  }

  afterCommit(fn: () => void): void {
    const frame = this.frames.at(-1)
    if (frame) {
      frame.hooks.push(fn)
      return
    }
    fn()
  }

  private begin(behavior: DbWriteBehavior): void {
    switch (behavior) {
      case 'deferred':
        this.client.exec('BEGIN DEFERRED')
        return
      case 'exclusive':
        this.client.exec('BEGIN EXCLUSIVE')
        return
      default:
        this.client.exec('BEGIN IMMEDIATE')
    }
  }

  private writeSavepoint<T>(fn: (tx: DbTx) => T): T {
    const depth = this.frames.length + 1
    this.client.exec(`SAVEPOINT sp_${depth}`)
    const frame: CommitFrame = { hooks: [], force: [] }
    this.frames.push(frame)
    try {
      const result = fn(this)
      this.client.exec(`RELEASE SAVEPOINT sp_${depth}`)
      this.frames.pop()
      const outer = this.frames.at(-1)!
      outer.hooks.push(...frame.hooks)
      outer.force.push(...frame.force)
      return result
    } catch (error) {
      if (this.frames.at(-1) === frame) this.frames.pop()
      try {
        this.client.exec(`ROLLBACK TO SAVEPOINT sp_${depth}`)
        this.client.exec(`RELEASE SAVEPOINT sp_${depth}`)
      } catch (rollbackError) {
        this.reportError('rollback', rollbackError)
      }
      throw error
    }
  }

  private rollbackOuter(): void {
    // A failed COMMIT can leave SQLite with no open transaction (it auto-rolled back).
    if (!this.client.isTransaction) return
    try {
      this.client.exec('ROLLBACK')
    } catch (rollbackError) {
      this.reportError('rollback', rollbackError)
    }
  }

  private runHooks(hooks: ReadonlyArray<() => void>): void {
    for (const hook of hooks) {
      try {
        hook()
      } catch (error) {
        this.reportError('afterCommit', error)
      }
    }
  }
}
