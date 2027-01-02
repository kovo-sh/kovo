/**
 * `StoreSessionCore`: root of the `StoreSession` class chain. Owns the SQLite handles,
 * transaction nesting, the bounded broker-exchange write queue (flush/retry/dead-letter),
 * run events, and workspace-scoped project/run lookups. Raw SQL writes stay in the
 * store-owned `store-session.ts` facade (`applyExchangeBatch` is its abstract hook).
 */
import type { DatabaseSync } from 'node:sqlite'
import { and, eq, sql } from 'drizzle-orm'
import type { PublicPersona } from '../../domain.ts'
import type { RunEventDto } from '../../shared/run-events.ts'
import { isSqliteBusyResultCode } from '../core/result/stage-result.ts'
import { err, ok, unwrapOrThrow, type Result } from '../core/fx/result.ts'
import { isDeletedRunRaceError, RunNotFoundError } from '../core/ports/oob-drain.ts'
import type { FixedOrHidden } from '../core/redact/hidden-text.ts'
import { DbContext, type DbWriteOptions } from './db-context.ts'
import { FilesToRemove } from './store-files-to-remove.ts'
import { RunEventSink } from './run-events.ts'
import * as tables from './schema.ts'
import type {
  FtsMode,
  PendingExchangeWrite,
  Project,
  Run,
  RunMissing,
  StoreDb,
  StoreSessionConfig,
  WorkspaceRow,
} from './store-session-types.ts'

const prepareRunRow = (db: StoreDb, workspaceId: string) =>
  db
    .select()
    .from(tables.runs)
    .where(
      and(eq(tables.runs.id, sql.placeholder('runId')), eq(tables.runs.workspaceId, workspaceId)),
    )
    .prepare()

export abstract class StoreSessionCore {
  readonly db: StoreDb
  readonly client: DatabaseSync
  protected readonly rawClient: DatabaseSync
  readonly workspace: WorkspaceRow
  readonly directory: string
  readonly ftsMode: FtsMode
  readonly ftsMaxBodyBytes: number
  readonly maxFullFtsDbBytes: number
  readonly ftsAvailable: boolean
  readonly ftsTableExists: boolean
  readonly dbContext: DbContext
  readonly filesToRemove: FilesToRemove
  /** Authoritative run-event persistence + post-commit `RunEventDto` fan-out (unscoped; never handed to tenant sessions). */
  readonly runEvents: RunEventSink
  private readonly listPersonasFn: (projectId: string) => PublicPersona[]

  /** Bounded async write queue for broker exchanges (flushed by microtask/size boundary). */
  private pendingExchanges: PendingExchangeWrite[] = []
  private readonly exchangeAttempts = new WeakMap<PendingExchangeWrite, number>()
  private readonly deadLetterExchanges: Array<{
    item: PendingExchangeWrite
    error: string
    at: number
  }> = []
  private runRowStatement: ReturnType<typeof prepareRunRow> | undefined
  private flushScheduled = false
  private _flushing = false
  private flushError: unknown = null
  /** Dropped exchanges whose dead-letter accounting failed too (a full disk refuses both). */
  private unaccountedExchanges = 0
  private static readonly maxPendingExchanges = 128
  private static readonly maxPoisonItemAttempts = 2
  private static readonly maxDeadLetterExchanges = 256

  constructor(config: StoreSessionConfig) {
    this.db = config.db
    this.client = config.client
    this.rawClient = config.rawClient ?? config.client
    this.workspace = config.workspace
    this.directory = config.directory
    // Preserve write ordering: never open a transaction while exchange writes are pending.
    this.dbContext = new DbContext(this.client, {
      beforeOuterBegin: () => this.flushPendingWrites(),
      busyDeadlineMs: config.busyDeadlineMs,
    })
    this.filesToRemove = new FilesToRemove(this.dbContext, this.directory)
    this.runEvents = new RunEventSink({
      db: this.db,
      workspaceId: this.workspace.id,
      context: this.dbContext,
      emitter: config.emitter,
      beforeStatement: () => this.flushBeforeStatement(),
    })
    this.ftsMode = config.ftsMode
    this.ftsMaxBodyBytes = config.ftsMaxBodyBytes
    this.maxFullFtsDbBytes = config.maxFullFtsDbBytes
    this.ftsAvailable = config.ftsAvailable
    this.ftsTableExists = config.ftsTableExists
    this.listPersonasFn = config.listProjectPersonas
  }

  get txDepth(): number {
    return this.dbContext.depth
  }

  listProjectPersonas(projectId: string): PublicPersona[] {
    return this.listPersonasFn(projectId)
  }

  tableExists(table: string): boolean {
    const row = this.client
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?")
      .get(table) as { name?: string } | undefined
    return Boolean(row?.name)
  }

  /**
   * Returns true when every child FK referencing `projects`, `runs`, `assignments`,
   * `replay_specs`, or `endpoints` in the opened SQLite DB declares `ON DELETE CASCADE`
   * (and the non-FK cascade triggers are installed). Legacy pre-cascade DBs return false and
   * automatically use the explicit topological child-before-parent delete fallback.
   */
  hasCascadeSchema(): boolean {
    const fkParents: Readonly<Record<string, true>> = {
      projects: true,
      runs: true,
      assignments: true,
      replay_specs: true,
      endpoints: true,
    }
    const childTables = [
      'project_assets',
      'project_specs',
      'personas',
      'runs',
      'threat_models',
      'chain_steps',
      'assignments',
      'facts',
      'graph_edges',
      'broker_exchanges',
      'replay_specs',
      'retest_runs',
      'coverage_entries',
      'canaries',
      'evidence',
      'findings',
      'patch_proposals',
      'reports',
      'messages',
      'events',
      'endpoints',
      'endpoint_params',
      'api_dependencies',
      'second_order_canaries',
      'board_members',
      'board_messages',
      'resource_samples',
      'lab_containers',
    ] as const
    for (const table of childTables) {
      if (!this.tableExists(table)) continue
      const fks = this.client.prepare(`PRAGMA foreign_key_list(${table})`).all() as Array<{
        table: string
        on_delete: string
      }>
      const relevant = fks.filter(fk => Object.hasOwn(fkParents, fk.table))
      if (!relevant.length || relevant.some(fk => fk.on_delete.toUpperCase() !== 'CASCADE')) {
        return false
      }
    }
    const triggerNames = new Set(
      (
        this.client
          .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger'")
          .all() as Array<{ name: string }>
      ).map(row => row.name),
    )
    if (!triggerNames.has('runs_after_delete_capability_ledger')) return false
    if (this.ftsTableExists && !triggerNames.has('runs_after_delete_fts')) return false
    return true
  }

  /** Exact pagination totals (indexed run_id COUNT); used by `runDetail` instead of hydration. */
  countRunRows(table: string, runId: string): number {
    const row = this.client
      .prepare(`SELECT count(*) AS c FROM ${table} WHERE run_id = ?`)
      .get(runId) as { c?: number } | undefined
    return Number(row?.c ?? 0)
  }

  effectiveRunTenant(runId: string): string | null {
    const row = this.rawClient
      .prepare(
        `SELECT COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') AS effective_tenant
       FROM runs r
       LEFT JOIN projects p ON p.id = r.project_id
       WHERE r.id = ? AND r.workspace_id = ?`,
      )
      .get(runId, this.workspace.id) as { effective_tenant?: string | null } | undefined
    if (!row) return null
    return row.effective_tenant || 'default'
  }

  requireProject(projectId: string): Project {
    const project = this.db
      .select()
      .from(tables.projects)
      .where(
        and(eq(tables.projects.id, projectId), eq(tables.projects.workspaceId, this.workspace.id)),
      )
      .get()
    if (!project) throw new Error('Project not found.')
    return project
  }

  /** Run rows are read several times per broker hop (every admission check reads live state): one reused statement. */
  findRun(runId: string): Result<Run, RunMissing> {
    this.runRowStatement ??= prepareRunRow(this.db, this.workspace.id)
    this.flushBeforeStatement()
    const run = this.runRowStatement.get({ runId })
    return run ? ok(run) : err({ kind: 'run_not_found' })
  }

  requireRun(runId: string): Run {
    return unwrapOrThrow(this.findRun(runId), () => new RunNotFoundError())
  }

  /** Inspect dead-lettered poison exchange writes (diagnostics & tests). */
  getDeadLetterExchanges(): ReadonlyArray<{
    item: PendingExchangeWrite
    error: string
    at: number
  }> {
    return this.deadLetterExchanges
  }

  private recordDeadLetter(item: PendingExchangeWrite, error: unknown): void {
    const base = error instanceof Error ? error.message : String(error)
    const cause =
      error && typeof error === 'object' && 'cause' in error
        ? (error as { cause?: unknown }).cause
        : undefined
    const causeMsg = cause instanceof Error ? cause.message : typeof cause === 'string' ? cause : ''
    const message = causeMsg && !base.includes(causeMsg) ? `${base}: ${causeMsg}` : base
    // The request already hit the wire: charge the run/assignment budget and emit a durable event
    // so a dropped row is never silent. Accounting failures propagate (the item stays dead-lettered).
    this.dbContext.write(() => this.applyDeadLetterAccounting(item, message))
    this.deadLetterExchanges.push({ item, error: message, at: Date.now() })
    if (this.deadLetterExchanges.length > StoreSessionCore.maxDeadLetterExchanges) {
      this.deadLetterExchanges.shift()
    }
  }

  /**
   * Durably flush every queued exchange write. Called by tests, teardown, snapshot capture and
   * every read-after-write path (`getExchange`, `runDetail`, `searchExchanges`, report authoring).
   * Safe to call repeatedly; a no-op when the queue is empty.
   */
  flushNow(): void {
    if (this.txDepth > 0) return
    if (this._flushing) return
    const priorError = this.flushError
    this.flushError = null
    if (!this.pendingExchanges.length) {
      if (priorError) throw priorError
      return
    }
    const batch = this.pendingExchanges.splice(0, this.pendingExchanges.length)
    this._flushing = true
    try {
      let begun = false
      try {
        // Successful flush recovers cleanly; clear any stale priorError. Events publish after COMMIT.
        this.dbContext.write(() => {
          begun = true
          this.applyExchangeBatch(batch)
        })
      } catch (error) {
        if (!begun) {
          this.pendingExchanges.unshift(...batch)
          throw error
        }
        // M-16 & M1: isolate per item on BOTH dead-run FK errors and non-FK poison rows so one
        // bad row never head-of-line blocks healthy sibling writes or wedges unrelated readers.
        // SL-SQL-02: the first BUSY item stops the loop (one busy_timeout wait, no in-call retries) and
        // requeues itself plus every unprocessed item in order; BUSY never counts as a poison attempt.
        const requeuedItems: PendingExchangeWrite[] = []
        let firstError: unknown = null
        for (let index = 0; index < batch.length; index += 1) {
          const item = batch[index]!
          try {
            this.dbContext.write(
              () => {
                this.applyExchangeBatch([item])
              },
              { busyDeadlineMs: 0 },
            )
          } catch (itemError) {
            if (isDeletedRunRaceError(itemError)) {
              // Dead run / deleted assignment (typed FK result code): drop this stale write cleanly.
              continue
            }
            if (isSqliteBusyResultCode(itemError)) {
              requeuedItems.push(...batch.slice(index))
              firstError ??= itemError
              break
            }
            const attempts = (this.exchangeAttempts.get(item) ?? 0) + 1
            this.exchangeAttempts.set(item, attempts)
            if (attempts < StoreSessionCore.maxPoisonItemAttempts) {
              requeuedItems.push(item)
              firstError ??= itemError
            } else {
              // Repeated non-FK poison row: dead-letter it instead of infinite head-of-line blocking.
              try {
                this.recordDeadLetter(item, itemError)
              } catch (accountingError) {
                this.unaccountedExchanges += 1
                firstError ??= accountingError
              }
            }
          }
        }
        if (requeuedItems.length > 0) this.pendingExchanges.unshift(...requeuedItems)
        if (requeuedItems.length > 0 || firstError) throw firstError ?? error
      }
    } finally {
      this._flushing = false
    }
  }

  unsavedExchanges(): number {
    return this.pendingExchanges.length + this.unaccountedExchanges
  }

  /**
   * Ordering flush before a transaction BEGIN or a direct client read. An empty queue is a no-op: a stale
   * background-flush error stays parked for the next explicit `flushNow()` (teardown / report authoring) instead of
   * failing an unrelated transaction or read that never touched the exchange queue.
   */
  flushPendingWrites(): void {
    if (this.pendingExchanges.length > 0) this.flushNow()
  }

  /**
   * Read-after-write ordering for one statement on `client`: the `Store` client proxy calls this per `prepare` / `exec`,
   * and a reused prepared statement calls it per execution. Inside a flush or an open transaction it is a no-op.
   */
  flushBeforeStatement(): void {
    if (!this._flushing && this.txDepth === 0) this.flushPendingWrites()
  }

  /** Queue one fully-redacted exchange row, flushing synchronously at the bounded size boundary. */
  enqueueExchange(item: PendingExchangeWrite): void {
    if (this.txDepth > 0) {
      this.applyExchangeBatch([item])
      return
    }
    this.pendingExchanges.push(item)
    if (this.pendingExchanges.length >= StoreSessionCore.maxPendingExchanges) {
      this.flushNow()
      return
    }
    this.scheduleFlush()
  }

  private scheduleFlush(): void {
    if (this.flushScheduled || this._flushing || this.txDepth > 0) return
    this.flushScheduled = true
    queueMicrotask(() => {
      this.flushScheduled = false
      if (!this.pendingExchanges.length || this._flushing || this.txDepth > 0) return
      try {
        this.flushNow()
      } catch (error) {
        this.flushError ??= error
      }
    })
  }

  afterCommit(fn: () => void): void {
    this.dbContext.afterCommit(fn)
  }

  transaction<T>(fn: () => T, options?: Pick<DbWriteOptions, 'behavior' | 'durable'>): T {
    return this.dbContext.write(() => fn(), options)
  }

  onRunEvent(runId: string, fn: (event: RunEventDto) => void): () => void {
    return this.runEvents.subscribe(runId, fn)
  }

  onWake(fn: () => void): () => void {
    return this.runEvents.onWake(fn)
  }

  emitWake(): void {
    this.runEvents.wake()
  }

  event<const M extends string>(
    runId: string | null,
    kind: string,
    message: FixedOrHidden<M>,
    detail: Record<string, unknown> = {},
  ) {
    return this.runEvents.append(runId, kind, message, detail)
  }

  unstoredEvents(runId: string): number {
    return this.runEvents.unstored(runId)
  }

  forgetUnstoredEvents(runId: string): void {
    this.runEvents.forget(runId)
  }

  /** Store-owned bulk insert of one exchange batch (implemented by the `StoreSession` facade). */
  protected abstract applyExchangeBatch(batch: readonly PendingExchangeWrite[]): void

  /** Store-owned budget charge + `broker.exchange_dead_letter` event for one dead-lettered write. */
  protected abstract applyDeadLetterAccounting(item: PendingExchangeWrite, error: string): void
}
