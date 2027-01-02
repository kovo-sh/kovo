/**
 * A verification that fails is recorded on its run even when the authorization read right after it hits a transient
 * storage fault (`SQLITE_BUSY`). The fault must not replace the real error, which the task supervisor would then drop.
 * Clean twin: a run that stopped being authorized still records no failure.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { Execution } from '../src/server/execution.ts'
import { Store } from '../src/server/store.ts'
import { placeRun } from './helpers/place-run.ts'
import { withEnv } from './helpers/with-env.ts'
import { approvedOriginsSet } from '../src/server/orchestration/execution-grants.ts'

/** Runs one baseline verification that throws, after `beforeThrow` changed what the next storage read sees. */
async function failVerification(
  t: TestContext,
  beforeThrow: (store: Store, runId: string, workerId: string) => void,
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-verify-read-fault-'))
  const store = new Store(dir)
  const execution = new Execution(store, { deterministicOnly: true })
  t.after(async () => {
    await execution.stop()
    store.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Verification read fault',
    seeds: ['http://127.0.0.1:9'],
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Record a failed verification',
    capabilityTier: 1,
  } as Parameters<Store['createRun']>[0])
  // A baseline verification is only queued for an approved target.
  store.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
  const approved = store.run(runId).candidates.map(asset => asset.id)
  assert.equal(approved.length, 1)
  placeRun(store, runId, { phase: 'verification', status: 'running', approved })

  let calls = 0
  // Only the first attempt runs here; the released worker must not be started again by the wake that follows it.
  execution.scheduleWake = () => undefined
  const attempted = Promise.withResolvers<string>()
  execution.verifier.verifyBaselineJob = async job => {
    calls += 1
    beforeThrow(store, runId, job.assignment.id)
    attempted.resolve(job.assignment.id)
    throw new Error('replay container exited early')
  }
  execution.driveVerification(store.run(runId), approvedOriginsSet(store.run(runId)))
  const workerId = await attempted.promise
  while (execution.active.has(workerId)) await new Promise(resolve => setImmediate(resolve))
  assert.equal(calls, 1)
  return { worker: store.worker(workerId), events: store.eventsAfter(runId, 0, 1000) }
}

test('a read fault after a failed verification does not drop the failure', async t => {
  const { worker, events } = await failVerification(t, (store, _runId, workerId) => {
    const read = store.findWorker.bind(store)
    store.findWorker = id => {
      if (id !== workerId) return read(id)
      store.findWorker = read // the fault is transient: the next read answers
      throw Object.assign(new Error('database is locked'), { code: 'ERR_SQLITE_ERROR', errcode: 5 })
    }
  })

  const retrying = events.find(e => e.kind === 'worker.retrying')
  assert.match(retrying?.message ?? '', /replay container exited early/)
  assert.equal(worker.status, 'queued')
  assert.equal(worker.attempt, 1, 'the failed attempt is counted')
  const fault = events.find(e => e.kind === 'lifecycle.settlement_failed')
  assert.equal(fault?.detail.failure, 'replay container exited early')
  assert.match(JSON.stringify(fault?.detail), /database is locked/)
})

test('clean twin: a verification whose goal was replaced records no failure', async t => {
  const { worker, events } = await failVerification(t, (store, runId) => {
    store.updateRun(runId, { goalRevision: store.run(runId).goalRevision + 1 })
  })

  assert.equal(
    events.some(e => e.kind === 'worker.retrying' || e.kind === 'worker.failed'),
    false,
  )
  assert.equal(worker.attempt ?? 0, 0)
})
