import assert from 'node:assert/strict'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

test('findings repository counts best-effort writes dropped under a competing SQLite write lock', async t => {
  // Single-attempt BUSY policy: the drop path is exercised without spending the 5s production retry budget per write.
  const { storage, dir } = makeStore(t, 'kovo-findings-drop-', { busyDeadlineMs: 0 })
  const origin = 'http://127.0.0.1:9'
  const { runId } = await setupApprovedRun(storage, { seeds: [origin] })
  const input = {
    runId,
    scopeRevision: 1,
    exchange: {
      origin,
      method: 'POST',
      pathAndQuery: '/items',
      status: 201,
      mediaType: 'application/json',
      body: JSON.stringify({ itemId: 'itm_6201' }),
      respHeaders: {},
    },
  }
  const dropped = () =>
    storage.findingsRepo.bestEffortWriteCounters()['storage.best_effort_dropped']
  assert.equal(dropped(), 0)

  storage.client.exec('PRAGMA busy_timeout = 150')
  using lock = new DatabaseSync(join(dir, 'kovo.sqlite'))
  lock.exec('BEGIN IMMEDIATE')
  try {
    assert.ok(storage.trackExchangeResources(input).length > 0)
    assert.ok(dropped() > 0)
    assert.equal(storage.listResourceSamples(runId).length, 0)
  } finally {
    lock.exec('ROLLBACK')
  }

  const lockedDropCount = dropped()
  storage.trackExchangeResources(input)
  assert.ok(storage.listResourceSamples(runId).length > 0)
  assert.equal(dropped(), lockedDropCount)
})
