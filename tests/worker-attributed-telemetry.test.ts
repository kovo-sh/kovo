import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { agentAssignment } from '../src/server/core/ids/broker-assignment.ts'
import { newProject, newRun } from '../src/domain.ts'
import { RUN_WORKER_CONCURRENCY_HARD_CEILINGS } from '../src/server/run-safety-budgets.ts'
import {
  disposeRunTokenTelemetry,
  lookupRunTokenTelemetry,
  recordTurnContext,
} from '../src/server/runtime/llm/token-telemetry.ts'
import { measuredRunTelemetry } from './helpers/run-telemetry.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'

const ORIGIN = 'https://attribution.example.test'
const ATTRIBUTION_COLUMNS = [
  'wire_seq',
  'worker_id',
  'auth_generation',
  'lease_mode',
  'lock_wait_ms',
  'origin_mutation_epoch',
  'fork_id',
] as const

function openRun(store: Store) {
  const project = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'Attribution',
      seeds: [ORIGIN],
    }),
  )
  const created = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Attribute exchanges',
      capabilityTier: 1,
    }),
  )
  store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
  const discovered = store.run(created.id)
  store.command({
    requestId: randomUUID(),
    runId: created.id,
    action: 'scope',
    assetIds: discovered.candidates.map(c => c.id),
    expectedScopeRevision: discovered.scopeRevision,
    consent: true,
    saveProject: true,
    capabilityTier: 1,
  })
  const run = store.run(created.id)
  const worker = store.makeWorker(run, 'investigation', run.candidates[0], 'Inspect', 'Attribute')
  return { run, worker }
}

function record(
  store: Store,
  ctx: ReturnType<typeof openRun>,
  path: string,
  attribution?: Parameters<typeof recordWireExchange>[1]['attribution'],
) {
  return recordWireExchange(store, {
    run: ctx.run,
    assignmentId: ctx.worker.id,
    exchange: {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: path,
      status: 200,
      body: '{"ok":true}',
      bodyTruncated: false,
    },
    secrets: [],
    ...(attribution ? { attribution } : {}),
  })
}

function columns(store: Store): Set<string> {
  const rows = store.client.prepare('PRAGMA table_info(broker_exchanges)').all() as Array<{
    name: string
  }>
  return new Set(rows.map(r => r.name))
}

function withStoreDir(t: test.TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-worker-attribution-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('fresh store persists wireSeq and attested worker attribution on broker_exchanges', t => {
  const store = openPrimedStore(withStoreDir(t))
  t.after(() => store.close())
  for (const column of ATTRIBUTION_COLUMNS) assert.ok(columns(store).has(column), column)
  const ctx = openRun(store)
  const sentAs = agentAssignment(ctx.worker.id, 'worker-a')
  const attributed = record(store, ctx, '/a', {
    workerId: sentAs,
    authGeneration: 3,
    leaseMode: 'exclusive',
    lockWaitMs: 42,
    originMutationEpoch: 7,
    forkId: 'fork-1',
  })
  const bare = record(store, ctx, '/b')
  const a = store.getExchange(ctx.run.id, attributed.id)
  assert.deepEqual(
    [a.workerId, a.authGeneration, a.leaseMode, a.lockWaitMs, a.originMutationEpoch, a.forkId],
    [sentAs, 3, 'exclusive', 42, 7, 'fork-1'],
  )
  const b = store.getExchange(ctx.run.id, bare.id)
  assert.deepEqual(
    [b.workerId, b.authGeneration, b.leaseMode, b.lockWaitMs, b.originMutationEpoch, b.forkId],
    [null, null, null, null, null, null],
  )
  assert.equal(typeof a.wireSeq, 'number')
  assert.equal(b.wireSeq, a.wireSeq! + 1)
})

test('malformed attribution fails closed before any row is written', t => {
  const store = openPrimedStore(withStoreDir(t))
  t.after(() => store.close())
  const ctx = openRun(store)
  assert.throws(() => record(store, ctx, '/neg', { lockWaitMs: -1 }), /lockWaitMs/)
  assert.throws(
    () => record(store, ctx, '/mode', { leaseMode: 'bogus' as never }),
    /unknown leaseMode/,
  )
  const count = store.client.prepare('SELECT count(*) AS c FROM broker_exchanges').get() as {
    c: number
  }
  assert.equal(count.c, 0)
})

test('wireSeq is monotonic and unique across concurrent callers sharing one store', async t => {
  const store = openPrimedStore(withStoreDir(t))
  t.after(() => store.close())
  const ctx = openRun(store)
  const ids: string[] = []
  await Promise.all(
    Array.from({ length: 4 }, async (_, worker) => {
      for (let i = 0; i < 5; i += 1) {
        await new Promise(resolve => setImmediate(resolve))
        const workerId = agentAssignment(ctx.worker.id, `worker-${worker}`)
        ids.push(record(store, ctx, `/w${worker}/${i}`, { workerId }).id)
      }
    }),
  )
  const seqs = ids.map(id => store.getExchange(ctx.run.id, id).wireSeq!)
  assert.equal(new Set(seqs).size, ids.length)
  for (let i = 1; i < seqs.length; i += 1)
    assert.ok(seqs[i]! > seqs[i - 1]!, `seq ${i} increases in record order`)
})

test('pre-C47 database migrates idempotently and continues the persisted wireSeq', t => {
  const dir = withStoreDir(t)
  let runId = ''
  let legacyId = ''
  let assignmentId = ''
  {
    const store = new Store(dir)
    const ctx = openRun(store)
    runId = ctx.run.id
    assignmentId = ctx.worker.id
    legacyId = record(store, ctx, '/legacy').id
    store.close()
  }
  const raw = new DatabaseSync(join(dir, 'kovo.sqlite'))
  for (const column of ATTRIBUTION_COLUMNS)
    raw.exec(`ALTER TABLE broker_exchanges DROP COLUMN ${column};`)
  raw.close()

  const migrated = new Store(dir)
  for (const column of ATTRIBUTION_COLUMNS) assert.ok(columns(migrated).has(column), column)
  Store.verifySchema(migrated.client)
  assert.equal(
    migrated.getExchange(runId, legacyId).wireSeq,
    null,
    'legacy rows keep NULL attribution',
  )
  const run = migrated.run(runId)
  const first = record(migrated, { run, worker: { id: assignmentId } as never }, '/after', {
    workerId: agentAssignment(assignmentId, 'w-1'),
  })
  assert.equal(migrated.getExchange(runId, first.id).wireSeq, 1)
  migrated.close()

  const reopened = new Store(dir)
  t.after(() => reopened.close())
  assert.equal(reopened.migrationReport.applied.length, 0)
  const next = record(
    reopened,
    { run: reopened.run(runId), worker: { id: assignmentId } as never },
    '/again',
  )
  assert.equal(
    reopened.getExchange(runId, next.id).wireSeq,
    2,
    'reopened store seeds from the persisted maximum',
  )
})

test('token telemetry keeps bounded per-worker token & cache-hit buckets with an overflow bucket', t => {
  const runId = `worker-telemetry-${randomUUID()}`
  t.after(() => disposeRunTokenTelemetry(runId))
  recordTurnContext({
    runId,
    workerId: 'worker-a',
    inputTokens: 1000,
    cachedInputTokens: 750,
    outputTokens: 40,
  })
  recordTurnContext({
    runId,
    workerId: 'worker-a',
    inputTokens: 1000,
    cachedInputTokens: 250,
    reasoningTokens: 9,
  })
  recordTurnContext({ runId, inputTokens: 500 })
  const ceiling = RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency
  for (let i = 0; i < ceiling + 10; i += 1)
    recordTurnContext({ runId, workerId: `lane-${i}`, inputTokens: 10 })

  const summary = measuredRunTelemetry(runId)
  assert.deepEqual(summary.workerBuckets['worker-a'], {
    turns: 2,
    inputTokens: 2000,
    cachedInputTokens: 1000,
    cacheWriteInputTokens: 0,
    outputTokens: 40,
    reasoningTokens: 9,
    cacheHitRate: 0.5,
  })
  const keys = Object.keys(summary.workerBuckets)
  assert.equal(keys.length, ceiling + 1, 'ceiling distinct workers plus the overflow bucket')
  assert.equal(
    summary.workerBuckets._overflow?.turns,
    11,
    'workers past the ceiling fold into _overflow',
  )
  assert.equal(
    summary.turnContext.turns,
    3 + ceiling + 10,
    'unattributed turns still count in turnContext',
  )
  assert.equal(lookupRunTokenTelemetry(`missing-${runId}`).kind, 'unavailable')
})
