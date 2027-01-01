/**
 * PROOF BRANCH, never merged. Claim 3.6: a store that is locked while a finished scan settles makes the run a failed one.
 *
 * A second SQLite connection takes the write lock between the close's last two writes: the worker's row is saved as
 * `complete`, the run's row is next. The close reads the clock there, and the clock is the test's. The lock is given back
 *   - at once: the ordinary case;
 *   - once the close gave up on the run's row, which it times with the same clock: the backstop finds the store free;
 *   - once the backstop gave up too.
 * The store waits for a lock on its own clock, so the second case takes 15 s and the third about 80 s.
 */
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { FINISH, startScan } from './state-proof-scanend-rig.test.ts'

type LockEnd = 'at once' | 'the close gave up' | 'the backstop gave up'

async function closeUnderLock(t: TestContext, until: LockEnd) {
  let onClockRead = (): void => undefined
  const s = await startScan(t, () => FINISH, {
    ...liveHostRuntime,
    wallNow: () => {
      onClockRead()
      return liveHostRuntime.wallNow()
    },
    monotonicNow: () => {
      onClockRead()
      return liveHostRuntime.monotonicNow()
    },
  })
  const [main] = s.store.client.prepare('PRAGMA database_list').all() as { file: string }[]
  const other = new DatabaseSync(main!.file, { timeout: 0 })
  const settledRows = other.prepare(
    `SELECT a.status AS worker, r.status AS run FROM runs r JOIN assignments a ON a.run_id = r.id
     WHERE r.id = ? AND a.title = 'Root agent and provers'`,
  )
  let lock: 'not yet' | 'held' | 'released' = 'not yet'
  let atLock: unknown = null
  /** Looks at the clock while the lock is held: the first still starts the stopwatch of the write, the next stops it. */
  let looks = 0
  const release = (): void => {
    if (lock === 'held') other.exec('ROLLBACK')
    lock = 'released'
  }
  onClockRead = () => {
    if (lock === 'held' && until === 'the close gave up' && (looks += 1) === 2) release()
    if (lock !== 'not yet') return
    const rows = settledRows.get(s.runId)
    if (rows?.['worker'] !== 'complete') return
    other.exec('BEGIN IMMEDIATE')
    lock = 'held'
    atLock = { ...rows }
    if (until === 'at once') release()
    // Only shortens each wait of the third case: the store's own retries still take their 5 s.
    if (until === 'the backstop gave up') s.store.client.exec('PRAGMA busy_timeout = 0')
  }
  const faults: string[] = []
  const onWarning = ({ message }: Error): void => {
    if (!message.startsWith('Run session close step')) return
    faults.push(message)
    if (message.includes('close_unsettled_run')) release()
  }
  process.on('warning', onWarning)
  t.after(() => {
    process.off('warning', onWarning)
    release()
    other.close()
  })
  const reported = Promise.race([s.nextEvent('report.complete'), s.nextEvent('report.partial')])
  await s.start()
  await reported
  assert.deepEqual(atLock, { worker: 'complete', run: 'running' }, 'the lock came between the two')
  const [end] = s.events('v9.option7.completed')
  assert.equal(end?.detail['stopReason'], 'finished', 'the scan itself ended well')
  const run = s.store.run(s.runId)
  const { partial, body } = s.lastReport()
  t.diagnostic(
    JSON.stringify({
      ...{ faults, status: run.status, isPartial: partial },
      hasCoverageSummary: Boolean(body.coverageSummary),
      workers: s.store.workerList(s.runId).map(w => w.status),
      unsettled: s.events('v9.option7.unsettled').length,
      mainSessions: s.mainSessions(),
    }),
  )
  return { s, run, faults }
}

const metLock = (faults: readonly string[], step: string): boolean =>
  faults.some(fault => fault.includes(`step ${step} failed`) && fault.includes('sqlite_lock'))

test('normal: a lock that is gone before the run is settled costs nothing', async t => {
  const { s, run, faults } = await closeUnderLock(t, 'at once')
  assert.deepEqual(faults, [])
  assert.deepEqual([run.status, s.lastReport().partial, s.mainSessions()], ['complete', false, 1])
})

test('CLAIM: a finished scan whose last write met a locked store is not a failed run', async t => {
  const { s, run, faults } = await closeUnderLock(t, 'the close gave up')
  assert.ok(metLock(faults, 'settle_run_status'), 'the close met the lock at the run row')
  assert.ok(!metLock(faults, 'close_unsettled_run'), 'the backstop did not')
  if (run.status === 'failed') assert.throws(() => s.command('resume'), /terminal/)
  assert.notEqual(run.status, 'failed', 'the run is settled as it ended, or left for the next try')
})

test('CLAIM, longer lock: a finished scan whose backstop met the lock too is not run again', async t => {
  const { s, faults } = await closeUnderLock(t, 'the backstop gave up')
  assert.ok(metLock(faults, 'settle_run_status') && metLock(faults, 'close_unsettled_run'))
  assert.equal(s.mainSessions(), 1, 'the main part of the scan ran once')
})
