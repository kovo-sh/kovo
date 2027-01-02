/**
 * W1-B `RunEventSink`: the single authoritative path for run-event persistence and live fan-out.
 *
 * Extracted from `StoreSession` (ledger `split` of `src/server/store-session.ts`). It owns:
 *  - inserting `events` rows (single lifecycle/audit events and broker-exchange batches);
 *  - publishing each inserted row as a typed `RunEventDto` (`v: 1`, `toRunEventDtoV1`) to `run:<id>`
 *    subscribers, plus the global `wake` signal (except for the scheduler's own `run.wake_step_failed`
 *    reports: waking on those would retry a persistent fault on the microtask queue forever);
 *  - message-thread notifications (`id: 0`, `kind: 'message'`, not persisted as an event row).
 *
 * Timing contract: every notification is queued with `DbContext.afterCommit`, so subscribers fire
 * only after the enclosing outermost `COMMIT` succeeds (dropped entirely on rollback), and always on
 * a later microtask — never synchronously inside the writer's call stack. Outside a transaction the
 * row is already committed, so the notification is simply queued on the next microtask. Subscribers
 * therefore always observe the committed row via `eventsAfter`.
 */
import type { EventEmitter } from 'node:events'
import { sql } from 'drizzle-orm'
import type { drizzle } from 'drizzle-orm/node-sqlite'
import { toRunEventDtoV1, WAKE_STEP_FAILED_EVENT_KIND, type RunEventDto } from '../../shared/run-events.ts'
import { redact, redactJsonValue } from '../redact.ts'
import { withBusyRetry, type DbContext } from './db-context.ts'
import * as tables from './schema.ts'

type EventRow = typeof tables.events.$inferSelect
type EventDraft = Omit<typeof tables.events.$inferInsert, 'workspaceId' | 'id'>

export interface RunEventSinkConfig {
  db: ReturnType<typeof drizzle>
  workspaceId: string
  context: DbContext
  emitter: EventEmitter
  /** Flushes queued exchange rows ahead of an append, so events keep their order after the exchanges they follow. */
  beforeStatement: () => void
}

/** One event insert, prepared once per sink: a live run appends several events per broker hop. */
const prepareEventInsert = (db: RunEventSinkConfig['db'], workspaceId: string) =>
  db.insert(tables.events).values({
    workspaceId,
    runId: sql.placeholder('runId'),
    kind: sql.placeholder('kind'),
    message: sql.placeholder('message'),
    detail: sql.placeholder('detail'),
    createdAt: sql.placeholder('createdAt'),
  }).returning().prepare()

export class RunEventSink {
  private readonly db: ReturnType<typeof drizzle>
  private readonly workspaceId: string
  private readonly context: DbContext
  private readonly emitter: EventEmitter
  private readonly beforeStatement: () => void
  /** Refused events by run: a report may be written long after the run ended, so only its deletion drops them. */
  private readonly refused = new Map<string, number>()
  private insertStatement: ReturnType<typeof prepareEventInsert> | undefined

  constructor(config: RunEventSinkConfig) {
    this.db = config.db
    this.workspaceId = config.workspaceId
    this.context = config.context
    this.emitter = config.emitter
    this.beforeStatement = config.beforeStatement
  }

  /** Persist one (redacted) run event and publish it after commit. */
  append(runId: string | null, kind: string, message: string, detail: Record<string, unknown> = {}): EventRow {
    let inserted: EventRow
    try {
      inserted = withBusyRetry(() => {
        this.insertStatement ??= prepareEventInsert(this.db, this.workspaceId)
        this.beforeStatement()
        return this.insertStatement.get({
          runId, kind, message: redact(message), detail: redactJsonValue(detail), createdAt: Date.now(),
        })
      })
    } catch (error) {
      if (runId !== null) this.refused.set(runId, this.unstored(runId) + 1)
      throw error
    }
    this.publish([inserted])
    return inserted
  }

  /** How often an event of `runId` could not be stored since this store was opened. */
  unstored(runId: string): number {
    return this.refused.get(runId) ?? 0
  }

  /** `runId` was deleted. */
  forget(runId: string): void {
    this.refused.delete(runId)
  }

  /** Persist pre-redacted event drafts in one statement (exchange batches) and publish after commit. */
  appendMany(drafts: readonly EventDraft[]): EventRow[] {
    if (!drafts.length) return []
    const inserted = this.db.insert(tables.events)
      .values(drafts.map(draft => ({ ...draft, workspaceId: this.workspaceId })))
      .returning().all()
    this.publish(inserted)
    return inserted
  }

  /** Notify `run:<id>` subscribers that a message thread changed (no event row is persisted). */
  notifyMessage(runId: string, threadId: string, role: string): void {
    const createdAt = Date.now()
    this.deferEmit(() => {
      this.emitter.emit('run:' + runId, toRunEventDtoV1({ id: 0, kind: 'message', message: '', detail: { threadId, role }, createdAt }, runId))
    })
  }

  /** Signal the global `wake` channel after the enclosing commit. */
  wake(): void {
    this.deferEmit(() => { this.emitter.emit('wake') })
  }

  /** Subscribe to committed `RunEventDto`s for one run; returns the unsubscribe function. */
  subscribe(runId: string, fn: (event: RunEventDto) => void): () => void {
    const channel = 'run:' + runId
    this.emitter.on(channel, fn)
    return () => { this.emitter.off(channel, fn) }
  }

  /** Subscribe to the global `wake` channel; returns the unsubscribe function. */
  onWake(fn: () => void): () => void {
    this.emitter.on('wake', fn)
    return () => { this.emitter.off('wake', fn) }
  }

  private publish(rows: readonly EventRow[]): void {
    if (!rows.length) return
    this.deferEmit(() => {
      for (const row of rows) {
        if (row.runId) this.emitter.emit('run:' + row.runId, toRunEventDtoV1(row, row.runId))
      }
      if (rows.some(row => row.kind !== WAKE_STEP_FAILED_EVENT_KIND)) this.emitter.emit('wake')
    })
  }

  private deferEmit(fn: () => void): void {
    this.context.afterCommit(() => { queueMicrotask(fn) })
  }
}
