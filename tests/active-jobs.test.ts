/** `ActiveJobs` owns the list of active jobs: who enters and who leaves. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ActiveJobs } from '../src/server/orchestration/active-jobs.ts'
import type { Assignment } from '../src/server/store.ts'

const ORIGIN = 'http://active-jobs-app:3000'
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
