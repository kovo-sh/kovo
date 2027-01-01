/** `ActiveJobs` owns the list of active jobs: who enters, who leaves, and what a parked approval may do. */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { rmSync } from 'node:fs'
import { test } from 'node:test'
import { Execution } from '../src/server/execution.ts'
import { ActiveJobs } from '../src/server/orchestration/active-jobs.ts'
import type { Assignment } from '../src/server/store.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { placeRun } from './helpers/place-run.ts'
import { placeWorker } from './helpers/place-worker.ts'

const ORIGIN = 'https://app.active-jobs.example'
const assignment = (id: string, runId = 'run-1') => ({ id, runId }) as Assignment
const admit = (jobs: ActiveJobs, scope: DisposableStack, row: Assignment) =>
  jobs.admit(scope, { assignment: row }, [ORIGIN], {
    controller: new AbortController(),
    holdsWorkerSlot: true,
  })

test('a job is listed at once and leaves when its scope ends', () => {
  const jobs = new ActiveJobs()
  const scope = new DisposableStack()
  const job = admit(jobs, scope, assignment('a'))
  assert.equal(jobs.get('a'), job)
  assert.deepEqual([...jobs.values()], [job])
  scope.dispose()
  assert.equal(jobs.size, 0)
})

test('an ended scope admits nothing', () => {
  const jobs = new ActiveJobs()
  const scope = new DisposableStack()
  scope.dispose()
  assert.throws(() => admit(jobs, scope, assignment('a')), ReferenceError)
  assert.equal(jobs.size, 0)
})

test('the end of an older job never removes the newer job of the same assignment', () => {
  const jobs = new ActiveJobs()
  const older = new DisposableStack()
  const newer = new DisposableStack()
  admit(jobs, older, assignment('a'))
  jobs.remove('a')
  const job = admit(jobs, newer, assignment('a'))
  older.dispose()
  assert.equal(jobs.get('a'), job)
})

test('only a job that is still parked resumes', () => {
  const jobs = new ActiveJobs()
  for (const end of ['none', 'scope', 'remove', 'run'] as const) {
    const scope = new DisposableStack()
    const job = admit(jobs, scope, assignment(end))
    jobs.park(job)
    assert.equal(jobs.has(end), false)
    if (end === 'scope') scope.dispose()
    if (end === 'remove') jobs.remove(end)
    if (end === 'run') jobs.disposeRun('run-1')
    jobs.resume(job)
    assert.equal(jobs.has(end), end === 'none', end)
    scope.dispose()
  }
  assert.equal(jobs.size, 0)
})

test('cleanup of a run aborts and drops its jobs only', () => {
  const jobs = new ActiveJobs()
  using scope = new DisposableStack()
  const mine = admit(jobs, scope, assignment('a'))
  const other = admit(jobs, scope, assignment('b', 'run-2'))
  jobs.disposeRun('run-1')
  assert.deepEqual([...jobs.keys()], ['b'])
  assert.deepEqual(
    [mine, other].map(j => j.controller.signal.aborted),
    [true, false],
  )
})

test('a job is off the list while a person decides, and the same job is back after the approval', async t => {
  const dir = storeScratchDir('kovo-active-jobs-')
  const store = openPrimedStore(dir)
  const execution = new Execution(store, { deterministicOnly: true })
  t.after(async () => {
    await execution.stop()
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(store, { environment: 'public', seeds: [ORIGIN] })
  placeRun(store, runId, {
    phase: 'investigation',
    status: 'running',
    capabilityTier: 3,
    approvalPolicy: 'strict',
  })
  const run = store.run(runId)
  const row = store.makeWorker(run, 'investigation', run.candidates[0], 'Worker', 'Ask once', {
    sourceOrigins: [ORIGIN],
  })
  const claimed = placeWorker(store, row.id, { status: 'running', lease: randomUUID() })!
  const scope = new DisposableStack()
  const job = admit(execution.active, scope, claimed)
  const waiting = execution.tier3Approvals.waitForTier3Approval(
    job,
    {
      ...{ origin: ORIGIN, method: 'DELETE', pathAndQuery: '/api/records/1' },
      ...{ rationale: 'Deletes one record', requestPreview: 'DELETE one record', secrets: [] },
    },
    job.controller.signal,
  )
  const card = () => store.listBoardMessages(runId).find(m => m.kind === 'approval')?.refApprovalId
  while (!card()) await new Promise(done => setImmediate(done))
  assert.equal(store.worker(row.id).status, 'waiting_approval')
  assert.equal(execution.active.has(row.id), false)
  store.command({
    ...{ requestId: randomUUID(), runId, action: 'decide_approval' },
    ...{ approvalId: card()!, decision: 'approved', scope: 'once' },
  } as Parameters<typeof store.command>[0])
  assert.equal((await waiting).approved, true)
  assert.equal(execution.active.get(row.id), job)
  scope.dispose()
  assert.equal(execution.active.has(row.id), false)
})
