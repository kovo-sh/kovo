/**
 * SL-SQL-02: one overall monotonic busy deadline per `withBusyRetry` call (no N x `busy_timeout` stacking),
 * numeric `errcode` BUSY classification, and the exchange-queue per-item fallback requeueing the whole
 * unprocessed tail on the first BUSY item. Real `node:sqlite` connections; < 5s.
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'
import { drizzle } from 'drizzle-orm/node-sqlite'
import { isSqliteBusyResultCode } from '../src/server/core/result/stage-result.ts'
import { DbContext, withBusyRetry } from '../src/server/storage/db-context.ts'
import { StoreSessionCore } from '../src/server/storage/store-session-core.ts'
import type {
  PendingExchangeWrite,
  WorkspaceRow,
} from '../src/server/storage/store-session-types.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

/** Scheduling slack for loaded CI hosts; still far below any stacked-retry worst case asserted against. */
const SLACK_MS = 250

function withLockedDb(t: { after: (fn: () => void) => void }, contenderBusyTimeoutMs: number) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-busy-budget-'))
  const file = join(dir, 'busy.sqlite')
  const holder = new DatabaseSync(file)
  holder.exec('PRAGMA journal_mode = WAL; CREATE TABLE t (x TEXT)')
  const contender = new DatabaseSync(file)
  contender.exec(`PRAGMA busy_timeout = ${contenderBusyTimeoutMs}`)
  holder.exec('BEGIN IMMEDIATE')
  t.after(() => {
    if (holder.isTransaction) holder.exec('ROLLBACK')
    contender.close()
    holder.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return { holder, contender }
}

/** A genuine node:sqlite BUSY error (second writer against a held write lock). */
function realBusyError(t: { after: (fn: () => void) => void }): Error {
  const { contender } = withLockedDb(t, 0)
  try {
    contender.exec('BEGIN IMMEDIATE')
  } catch (error) {
    return error as Error
  }
  throw new Error('expected the contending BEGIN IMMEDIATE to fail with SQLITE_BUSY')
}

describe('isSqliteBusyResultCode (numeric errcode classifier)', () => {
  test('a real node:sqlite lock conflict carries errcode 5 and classifies busy', t => {
    const error = realBusyError(t) as Error & { errcode?: unknown }
    assert.equal(error.errcode, 5)
    assert.equal(isSqliteBusyResultCode(error), true)
  })

  test('primary and extended BUSY codes are busy; LOCKED, other codes and message-only errors are not', () => {
    const coded = (errcode: number) => Object.assign(new Error('sqlite failure'), { errcode })
    assert.equal(isSqliteBusyResultCode(coded(5)), true)
    assert.equal(isSqliteBusyResultCode(coded(261)), true, 'SQLITE_BUSY_RECOVERY')
    assert.equal(isSqliteBusyResultCode(coded(517)), true, 'SQLITE_BUSY_SNAPSHOT')
    assert.equal(isSqliteBusyResultCode(coded(773)), true, 'SQLITE_BUSY_TIMEOUT')
    assert.equal(isSqliteBusyResultCode(coded(6)), false, 'SQLITE_LOCKED is not a busy wait')
    assert.equal(isSqliteBusyResultCode(coded(19)), false)
    assert.equal(
      isSqliteBusyResultCode(new Error('database is locked')),
      false,
      'message text alone never classifies',
    )
    assert.equal(
      isSqliteBusyResultCode(Object.assign(new Error('x'), { code: 'SQLITE_BUSY' })),
      false,
    )
    assert.equal(isSqliteBusyResultCode('database is locked'), false)
    assert.equal(isSqliteBusyResultCode(null), false)
    assert.equal(isSqliteBusyResultCode(undefined), false)
  })

  test('follows the cause chain (query wrappers) and terminates on cycles', () => {
    assert.equal(
      isSqliteBusyResultCode(
        new Error('Failed query', { cause: Object.assign(new Error('inner'), { errcode: 5 }) }),
      ),
      true,
    )
    const cyclic: { cause?: unknown } = {}
    cyclic.cause = { cause: cyclic }
    assert.equal(isSqliteBusyResultCode(cyclic), false)
  })
})

describe('withBusyRetry overall deadline', () => {
  test('non-busy errors are rethrown after exactly one attempt', () => {
    let attempts = 0
    const failure = Object.assign(new Error('constraint'), { errcode: 19 })
    assert.throws(
      () =>
        withBusyRetry(
          () => {
            attempts += 1
            throw failure
          },
          { deadlineMs: 1_000 },
        ),
      e => e === failure,
    )
    assert.equal(attempts, 1)
  })

  test('immediate BUSY retries stop at the deadline and rethrow the busy error', () => {
    let attempts = 0
    const busy = Object.assign(new Error('busy'), { errcode: 5 })
    const startedAt = performance.now()
    assert.throws(
      () =>
        withBusyRetry(
          () => {
            attempts += 1
            throw busy
          },
          { deadlineMs: 60 },
        ),
      e => e === busy,
    )
    const elapsed = performance.now() - startedAt
    assert.ok(attempts > 1, `expected retries inside the deadline, got ${attempts}`)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'immediate-busy-retries-stop-at-the',
      ms: elapsed,
      budgetMs: 60 + SLACK_MS,
    })
  })

  test('a transient BUSY followed by success returns the value', () => {
    let attempts = 0
    const value = withBusyRetry(
      () => {
        attempts += 1
        if (attempts < 3) throw Object.assign(new Error('busy'), { errcode: 517 })
        return 'ok'
      },
      { deadlineMs: 1_000 },
    )
    assert.equal(value, 'ok')
    assert.equal(attempts, 3)
  })
})

describe('DbContext.write busy budget against a real held write lock', () => {
  test('busy_timeout waits are bounded by one overall deadline, not stacked per attempt', t => {
    const { contender } = withLockedDb(t, 40)
    let ran = false
    const startedAt = performance.now()
    assert.throws(
      () =>
        new DbContext(contender).write(
          () => {
            ran = true
          },
          { busyDeadlineMs: 300 },
        ),
      e => isSqliteBusyResultCode(e),
    )
    const elapsed = performance.now() - startedAt
    assert.equal(ran, false)
    assert.equal(contender.isTransaction, false)
    assert.ok(elapsed >= 150, `expected retries up to the deadline, gave up after ${elapsed}ms`)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'busy-timeout-waits-are-bounded-by',
      ms: elapsed,
      budgetMs: 300 + SLACK_MS,
    })
  })

  test('busyDeadlineMs 0 makes exactly one busy_timeout wait (legacy stacking would take >= 6x)', t => {
    const { contender } = withLockedDb(t, 200)
    const startedAt = performance.now()
    assert.throws(
      () => new DbContext(contender).write(() => undefined, { busyDeadlineMs: 0 }),
      e => isSqliteBusyResultCode(e),
    )
    const elapsed = performance.now() - startedAt
    assert.ok(elapsed >= 150, `busy_timeout not honored (${elapsed}ms)`)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'busydeadlinems-0-makes-exactly-one-busy',
      ms: elapsed,
      budgetMs: 200 + SLACK_MS,
    })
  })

  test('once the lock is released the same context writes normally', t => {
    const { holder, contender } = withLockedDb(t, 0)
    holder.exec('COMMIT')
    new DbContext(contender).write(() => {
      contender.exec("INSERT INTO t (x) VALUES ('after')")
    })
    assert.deepEqual(
      holder
        .prepare('SELECT x FROM t')
        .all()
        .map(r => r.x),
      ['after'],
    )
  })
})

type Step = (tags: readonly string[]) => void

/** Minimal concrete session over a real SQLite table; each step scripts one `applyExchangeBatch` call. */
class ScriptedExchangeSession extends StoreSessionCore {
  readonly calls: string[][] = []
  private readonly steps: Step[]

  constructor(client: DatabaseSync, steps: Step[]) {
    super({
      db: drizzle({ client }),
      client,
      workspace: { id: 'ws-busy-budget' } as WorkspaceRow,
      directory: '',
      emitter: new EventEmitter(),
      ftsMode: 'off',
      ftsMaxBodyBytes: 0,
      maxFullFtsDbBytes: 0,
      ftsAvailable: false,
      ftsTableExists: false,
      listProjectPersonas: () => [],
      busyDeadlineMs: undefined,
    })
    this.steps = steps
  }

  protected applyExchangeBatch(batch: readonly PendingExchangeWrite[]): void {
    const tags = batch.map(item => item.eventMessage)
    this.calls.push(tags)
    const step = this.steps.shift()
    if (!step) throw new Error(`unscripted applyExchangeBatch call for [${tags.join(',')}]`)
    step(tags)
    for (const tag of tags) this.client.prepare('INSERT INTO applied (tag) VALUES (?)').run(tag)
  }

  readonly deadLetterCharges: Array<{ tag: string; error: string }> = []

  protected applyDeadLetterAccounting(item: PendingExchangeWrite, error: string): void {
    this.deadLetterCharges.push({ tag: item.eventMessage, error })
  }
}

const exchange = (tag: string) =>
  ({
    row: {},
    ftsBody: null,
    eventMessage: tag,
    eventDetail: {},
  }) as unknown as PendingExchangeWrite

describe('exchange queue per-item fallback on BUSY', () => {
  test('first BUSY item stops the loop, requeues it plus the unprocessed tail in order, and is never a poison attempt', t => {
    const busy = realBusyError(t)
    const client = new DatabaseSync(':memory:')
    t.after(() => client.close())
    client.exec('CREATE TABLE applied (tag TEXT)')
    const poison = new Error('poison row')
    const ok: Step = () => {}
    const failBatch: Step = () => {
      throw new Error('batch failed')
    }
    const busyWrapped: Step = () => {
      throw new Error('Failed query', { cause: busy })
    }
    const session = new ScriptedExchangeSession(client, [
      // flush 1: [a,b,c,d] batch fails -> a ok, b BUSY -> requeue [b,c,d] without touching c/d
      failBatch,
      ok,
      busyWrapped,
      // flush 2: [b,c,d] batch fails -> b BUSY again -> requeue [b,c,d]
      failBatch,
      busyWrapped,
      // flush 3: [b,c,d] batch fails -> b poison (first counted attempt: requeue), c ok, d ok
      failBatch,
      () => {
        throw poison
      },
      ok,
      ok,
      // flush 4: [b] succeeds
      ok,
    ])
    for (const tag of ['a', 'b', 'c', 'd']) session.enqueueExchange(exchange(tag))

    assert.throws(
      () => session.flushNow(),
      e => e instanceof Error && e.cause === busy,
    )
    assert.deepEqual(session.calls, [['a', 'b', 'c', 'd'], ['a'], ['b']])
    assert.throws(
      () => session.flushNow(),
      e => e instanceof Error && e.cause === busy,
    )
    assert.deepEqual(session.calls.slice(3), [['b', 'c', 'd'], ['b']])
    assert.throws(
      () => session.flushNow(),
      e => e === poison,
    )
    assert.deepEqual(session.calls.slice(5), [['b', 'c', 'd'], ['b'], ['c'], ['d']])
    session.flushNow()
    assert.deepEqual(session.calls.slice(9), [['b']])

    assert.deepEqual(
      session.getDeadLetterExchanges(),
      [],
      'BUSY retries must not count toward the poison dead-letter budget',
    )
    assert.deepEqual(
      session.deadLetterCharges,
      [],
      'BUSY retries never charge dead-letter accounting',
    )
    assert.deepEqual(
      client
        .prepare('SELECT tag FROM applied ORDER BY rowid')
        .all()
        .map(r => r.tag),
      ['a', 'c', 'd', 'b'],
    )
  })
})

describe('exchange queue dead-letter accounting', () => {
  test('a repeated poison row is dead-lettered exactly once with a budget charge; siblings land', t => {
    const client = new DatabaseSync(':memory:')
    t.after(() => client.close())
    client.exec('CREATE TABLE applied (tag TEXT)')
    const poison = new Error('poison row')
    const failBatch: Step = () => {
      throw new Error('batch failed')
    }
    const throwPoison: Step = () => {
      throw poison
    }
    const session = new ScriptedExchangeSession(client, [
      // flush 1: [p,q] batch fails -> p poison (attempt 1, requeue), q ok
      failBatch,
      throwPoison,
      () => {},
      // flush 2: [p] batch fails -> p poison (attempt 2) -> dead-letter + accounting, no rethrow
      failBatch,
      throwPoison,
    ])
    session.enqueueExchange(exchange('p'))
    session.enqueueExchange(exchange('q'))
    assert.throws(
      () => session.flushNow(),
      e => e === poison,
    )
    assert.deepEqual(session.deadLetterCharges, [])
    assert.doesNotThrow(() => session.flushNow())
    assert.deepEqual(session.deadLetterCharges, [{ tag: 'p', error: 'poison row' }])
    assert.deepEqual(
      session.getDeadLetterExchanges().map(d => d.item.eventMessage),
      ['p'],
    )
    assert.deepEqual(
      client
        .prepare('SELECT tag FROM applied ORDER BY rowid')
        .all()
        .map(r => r.tag),
      ['q'],
    )
  })
})
