/**
 * CE6: a store written by the retired post-run reviewer keeps that reviewer's requests out of every run-fact reader
 * alike (origin rows, `coverageSummary` groups, coverage-gap telemetry). Real run store, no model.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { observedRunExchangeGroups } from '../src/server/storage/repos/run-coverage-reads.ts'
import { Store } from '../src/server/store.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const SEALED = 'policy.tier2_judged.post_run_sealed'

async function openRun(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ce6-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const current = storage.run(run.id)
  const candidate = current.candidates[0]!
  const worker = storage.makeWorker(current, 'investigation', candidate, 'worker-1', 'Work')
  const record = (pathAndQuery: string): string =>
    storage.recordExchange({
      runId: run.id,
      assignmentId: worker.id,
      scopeRevision: 1,
      origin: ORIGIN,
      finalOrigin: ORIGIN,
      redirectOrigins: [],
      method: 'GET',
      pathAndQuery,
      personaHandle: 'member_a',
      status: 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: {},
      body: '{}',
      extent: 'whole',
      durationMs: 1,
    }).id
  const read = () => ({
    originRows: storage.findingsRepo.listRunBrokerOriginRows(run.id).map(r => r.id),
    telemetry: storage.runTelemetryRows.coverageTelemetry(run.id).exchanges.map(r => r.id),
    groups: Object.fromEntries(
      observedRunExchangeGroups(storage.db, run.id).map(g => [g.pathAndQuery, g.count]),
    ),
  })
  const seal = (detail: Record<string, unknown>, kind = SEALED) =>
    storage.event(run.id, kind, 'Sealed.', detail)
  return { record, read, seal }
}

test('every reader drops exactly the sealed post-run exchanges, across several seals', async t => {
  const { record, read, seal } = await openRun(t)
  const scanned = [record('/api/shared'), record('/api/scan-only')]
  const sealed = [record('/api/shared'), record('/api/post-run-only'), record('/api/post-run-only')]
  seal({ exchangeIds: sealed.slice(0, 2) })
  seal({ exchangeIds: sealed.slice(2) })
  const { originRows, telemetry, groups } = read()
  assert.deepEqual(originRows, scanned)
  assert.deepEqual([...telemetry].sort(), [...scanned].sort())
  assert.deepEqual(groups, { '/api/shared': 1, '/api/scan-only': 1 })
})

test('no seal, a malformed seal or another event kind drops nothing from any reader', async t => {
  const { record, read, seal } = await openRun(t)
  const ids = [record('/api/a'), record('/api/b')]
  const assertAll = () => {
    const { originRows, telemetry, groups } = read()
    assert.deepEqual(originRows, ids)
    assert.deepEqual([...telemetry].sort(), [...ids].sort())
    assert.deepEqual(groups, { '/api/a': 1, '/api/b': 1 })
  }
  assertAll()
  seal({})
  seal({ exchangeIds: ids[0] })
  // A `null` member must not turn the exclusion into SQL's never-true `NOT IN (NULL)`.
  seal({ exchangeIds: [null, 7] })
  seal({ exchangeIds: ids }, 'policy.tier2_judged.other')
  assertAll()
})
