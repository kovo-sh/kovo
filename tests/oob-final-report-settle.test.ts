/**
 * The final verification report has ONE settle path (`scheduleFinalReport`): the synchronous nothing-pending path,
 * the preflight-failure path, and the async drain path all absorb a non-deleted-run `commitFinalReport` failure,
 * record the run `failed` with a coordinator message, and never let the error escape the wake loop. A transient
 * SQLite lock instead leaves the run in verification so the next wake retries the finalize.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { eq } from 'drizzle-orm'

import { Execution } from '../src/server/execution.ts'
import {
  scheduleFinalReport,
  type FinalizeHost,
} from '../src/server/orchestration/assignments/oob-drain.ts'
import { messages, reports } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

function makeTempStore(t: TestContext): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-final-report-settle-'))
  const store = new Store(dir)
  t.after(() => {
    try {
      store.close()
    } catch {
      /* already closed */
    }
    rmSync(dir, { recursive: true, force: true })
  })
  return store
}

async function verificationRun(store: Store, origin: string) {
  const { runId } = await setupApprovedRun(store, {
    seeds: [origin],
    tier: 3,
    environment: 'public',
  })
  store.updateRun(runId, { phase: 'verification', status: 'running' })
  return store.run(runId)
}

const settle = () => new Promise(resolve => setTimeout(resolve, 50))

const diskFull = () =>
  Object.assign(new Error('SQLITE_FULL: database or disk is full'), { code: 'SQLITE_FULL' })

function reportCount(store: Store, runId: string): number {
  return store.db.select().from(reports).where(eq(reports.runId, runId)).all().length
}

function failureMessages(store: Store, runId: string): string[] {
  return store.db
    .select()
    .from(messages)
    .where(eq(messages.runId, runId))
    .all()
    .map(m => m.content)
    .filter(content => /final report could not be written/i.test(content))
}

describe('final report settle path', () => {
  test('wake() survives a sync-path commit failure and the run settles failed', async t => {
    const store = makeTempStore(t)
    const run = await verificationRun(store, 'https://settle-sync.fixture.test')
    const execution = new Execution(store)
    t.after(() => execution.stop())
    store.writeReport = () => {
      throw diskFull()
    }

    assert.doesNotThrow(() => execution.wake(), 'a commit failure must never escape the wake loop')
    await settle()

    const settled = store.run(run.id)
    assert.equal(settled.status, 'failed', 'the run must end in a recorded failed state')
    assert.equal(settled.phase, 'verification')
    assert.equal(reportCount(store, run.id), 0)
    assert.equal(
      failureMessages(store, run.id).length,
      1,
      'the failure is recorded for the operator',
    )
  })

  test('transient lock: commit SQLITE_BUSY leaves the run in verification and the next wake writes the report', async t => {
    const store = makeTempStore(t)
    const run = await verificationRun(store, 'https://settle-busy.fixture.test')
    const execution = new Execution(store)
    t.after(() => execution.stop())
    const realWriteReport = store.writeReport.bind(store)
    const busyErr = Object.assign(new Error('database is locked'), { code: 'SQLITE_BUSY' })
    store.writeReport = () => {
      throw busyErr
    }

    assert.doesNotThrow(
      () => execution.wake(),
      'a transient commit failure must never escape the wake loop',
    )
    await settle()

    const held = store.run(run.id)
    assert.equal(held.status, 'running', 'a transient lock must not settle the run failed')
    assert.equal(held.phase, 'verification')
    assert.equal(reportCount(store, run.id), 0)
    assert.equal(failureMessages(store, run.id).length, 0)

    store.writeReport = realWriteReport
    execution.wake()
    await settle()

    assert.equal(store.run(run.id).status, 'complete', 'the next wake retries the finalize')
    assert.equal(reportCount(store, run.id), 1)
  })

  test('clean twin: wake() on a healthy store still writes the complete report', async t => {
    const store = makeTempStore(t)
    const run = await verificationRun(store, 'https://settle-clean.fixture.test')
    const execution = new Execution(store)
    t.after(() => execution.stop())

    execution.wake()
    await settle()

    assert.equal(store.run(run.id).status, 'complete')
    assert.equal(reportCount(store, run.id), 1)
    assert.equal(failureMessages(store, run.id).length, 0)
  })

  test('preflight path: pending() and commit both fail -> run failed, no throw, errors surfaced', async t => {
    const store = makeTempStore(t)
    const run = await verificationRun(store, 'https://settle-preflight.fixture.test')
    const commitErr = diskFull()
    store.writeReport = () => {
      throw commitErr
    }
    const observed: unknown[] = []
    let finalized = 0
    const host: FinalizeHost = {
      storage: store,
      relay: {
        pending: () => {
          throw new Error('relay unavailable')
        },
        promoteLate: () => [],
      },
      draining: new Set(),
      lastDrain: new Map(),
      onError: err => observed.push(err),
      onFinalized: () => {
        finalized += 1
      },
    }

    assert.doesNotThrow(() => scheduleFinalReport(host, run))
    await settle()

    assert.equal(store.run(run.id).status, 'failed')
    assert.equal(finalized, 0, 'onFinalized fires only after a committed report')
    assert.ok(observed.includes(commitErr), 'the commit failure is surfaced, not silently dropped')
  })

  test('async path: commit failure after drain settles the run failed', async t => {
    const store = makeTempStore(t)
    const run = await verificationRun(store, 'https://settle-async.fixture.test')
    const commitErr = diskFull()
    store.writeReport = () => {
      throw commitErr
    }
    const observed: unknown[] = []
    const host: FinalizeHost = {
      storage: store,
      relay: { pending: () => [{ id: 'sub-1' }], promoteLate: () => [] },
      draining: new Set(),
      lastDrain: new Map(),
      drain: async () => ({ kind: 'drained', oobDrainMs: 1, promotedLate: 0, remaining: 0 }),
      onError: err => observed.push(err),
    }

    scheduleFinalReport(host, run)
    await settle()

    assert.equal(store.run(run.id).status, 'failed')
    assert.deepEqual(observed, [commitErr])
    assert.equal(host.draining.has(run.id), false)
  })
})
