/**
 * A marker and the id of its database row travel side by side. One callback goes through the real listener, the real
 * store and the real callback store: the row is marked as triggered and the callback is accepted under that row id.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { canaryRowIdText } from '../src/server/core/ids/canary-row-id.ts'
import '../src/server/storage/oob-relay.ts'
import { Store } from '../src/server/store.ts'

test('a callback marks the row of its marker and is accepted under the id of that row', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-canary-row-id-'))
  const store = new Store(dir)
  const broker = new CanaryBroker({
    storage: store,
    publicProfile: { allowlist: ['127.0.0.1'] },
  })
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.projectsRepo.createProject({
    requestId: randomUUID(),
    name: 'Row id and marker',
    seeds: ['https://app.example.test'],
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Benign canary verification.',
    capabilityTier: 1,
    ...{ budgetUsd: 1, budgetRequests: 0, maxRpsPerOrigin: 1, workerConcurrency: 1 },
    workerMaxTurns: 1,
  })
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  const called = broker.mintCanary(runId, 'called')
  const silent = broker.mintCanary(runId, 'silent')
  const rowId = canaryRowIdText(called.id)
  assert.notEqual(rowId, called.token)
  assert.equal(store.boundaryRows.findCanary(called.token, runId)?.triggered, false)

  const res = await fetch(called.httpUrl, { signal: AbortSignal.timeout(4_000) })
  await res.arrayBuffer()
  assert.equal(res.status, 200)

  // Read the rows before `checkCanary`, which would mark a row that the callback itself left unmarked.
  const row = store.boundaryRows.findCanary(called.token, runId)
  assert.ok(row)
  assert.equal(canaryRowIdText(row.id), rowId)
  assert.equal(row.triggered, true)
  assert.equal(row.triggerDetail?.hitCount, 1)
  assert.equal(store.boundaryRows.findCanary(silent.token, runId)?.triggered, false)

  const { callbacks } = broker.checkOob({ canaryId: called.id })
  assert.deepEqual(
    callbacks.map(callback => [callback.token, callback.canaryId, callback.runId]),
    [[called.token, rowId, runId]],
  )
  assert.deepEqual(broker.oob.rejections(), [])
  assert.equal(broker.checkOob({ canaryId: silent.id }).matched, false)
})
