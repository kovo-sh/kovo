/**
 * Proof (P1 candidate 16): a transient SQLite write-lock fault surfacing through a plain read must never revoke a live
 * job. Every `client.prepare` on the Store's proxied client first runs `session.flushPendingWrites()`; with queued
 * exchanges a BEGIN can fail with SQLITE_BUSY after busy_timeout, so `storage.worker()` / `storage.run()` throw a
 * transient error. The wake loop's own rule is that only a typed missing-run lookup means the run is gone, so a
 * transient read fault must be reported (`run.wake_step_failed`) and leave the job, its claim and the coordinator
 * task untouched. Clean twin: a real lease change still revokes the job in the same wake shape.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { RunNotFoundError } from '../src/server/core/ports/oob-drain.ts'
import { Execution } from '../src/server/execution.ts'
import type { ActiveJobs } from '../src/server/orchestration/active-jobs.ts'
import type { ExecCoordinatorTask } from '../src/server/orchestration/exec-exchange.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { placeRun } from './helpers/place-run.ts'
import { placeWorker } from './helpers/place-worker.ts'

interface WakeInternals {
  active: ActiveJobs
  coordinator: Map<string, ExecCoordinatorTask>
  threatModeling: Map<string, ExecCoordinatorTask>
}

/** A genuine node:sqlite SQLITE_BUSY error (second writer, busy_timeout = 0) — the exact shape a BEGIN raises. */
function realSqliteBusyError(dir: string): unknown {
  const path = join(dir, 'busy-probe.sqlite')
  const holder = new DatabaseSync(path)
  const writer = new DatabaseSync(path)
  try {
    holder.exec('PRAGMA journal_mode = WAL; CREATE TABLE t (x INTEGER)')
    writer.exec('PRAGMA busy_timeout = 0')
    holder.exec('BEGIN IMMEDIATE')
    try {
      writer.exec('BEGIN IMMEDIATE')
    } catch (error) {
      return error
    }
    throw new Error('expected SQLITE_BUSY from the second writer')
  } finally {
    try {
      holder.exec('ROLLBACK')
    } catch {
      /* no open transaction */
    }
    holder.close()
    writer.close()
  }
}

function setup(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-wake-transient-read-'))
  const store = new Store(dir)
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Wake transient read',
    seeds: ['http://127.0.0.1:9'],
    environment: 'local-lab',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Transient read fault keeps live job',
    sourceMode: 'public',
    capabilityTier: 1,
  } as Parameters<Store['createRun']>[0])
  placeRun(store, runId, { phase: 'investigation', status: 'running' })
  store.runsWithPendingRetests = () => []
  store.runnable = () => []
  const run = store.run(runId)
  const made = store.makeWorker(
    run,
    'investigation',
    run.candidates[0],
    'Inspect',
    'Verify controls',
  )
  placeWorker(store, made.id, { status: 'running', lease: 'lease-1' })

  const events: Array<{
    runId: string | null
    kind: string
    detail: Record<string, unknown> | undefined
  }> = []
  const originalEvent = store.event.bind(store)
  const eventWrite = { active: false }
  store.event = ((...args: Parameters<Store['event']>) => {
    events.push({ runId: args[0], kind: args[1], detail: args[3] })
    eventWrite.active = true
    try {
      return originalEvent(...args)
    } finally {
      eventWrite.active = false
    }
  }) as Store['event']

  const execution = new Execution(store, { deterministicOnly: true })
  const internals = execution as unknown as WakeInternals
  const jobScope = new DisposableStack()
  const job = internals.active.admit(jobScope, { assignment: store.worker(made.id) }, [], {
    controller: new AbortController(),
    holdsWorkerSlot: true,
  })
  const coordinatorTask: ExecCoordinatorTask = {
    controller: new AbortController(),
    goalRevision: run.goalRevision,
    scopeRevision: run.scopeRevision,
  }
  internals.coordinator.set(runId, coordinatorTask)
  const threatModelTask: ExecCoordinatorTask = {
    controller: new AbortController(),
    goalRevision: run.goalRevision,
    scopeRevision: run.scopeRevision,
  }
  internals.threatModeling.set(runId, threatModelTask)

  t.after(async () => {
    jobScope.dispose()
    internals.coordinator.delete(runId)
    internals.threatModeling.delete(runId)
    await execution.stop()
    try {
      store.close()
    } catch {
      /* already closed */
    }
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  return {
    dir,
    store,
    execution,
    internals,
    runId,
    workerId: made.id,
    job,
    coordinatorTask,
    threatModelTask,
    events,
    eventWrite,
  }
}

test('a transient SQLITE_BUSY on the authorize read never revokes the live worker or coordinator', t => {
  const {
    dir,
    store,
    execution,
    internals,
    runId,
    workerId,
    job,
    coordinatorTask,
    threatModelTask,
    events,
    eventWrite,
  } = setup(t)
  const busy = realSqliteBusyError(dir)
  const session = store.session as unknown as { flushPendingWrites(): void }
  const originalFlush = session.flushPendingWrites.bind(session)
  let locked = true
  // The real Proxy `prepare` hook calls this before every read; a queued-exchange BEGIN failing BUSY throws here.
  // The fault-report event insert is exempt only so its own 5s `withBusyRetry` deadline stays out of this < 5s proof.
  session.flushPendingWrites = () => {
    if (locked && !eventWrite.active) throw busy
    originalFlush()
  }

  assert.doesNotThrow(() => execution.wake())
  locked = false

  assert.equal(
    job.controller.signal.aborted,
    false,
    'a transient read fault must not abort the live worker',
  )
  assert.equal(internals.active.get(workerId), job, 'the live worker must stay in ctx.active')
  assert.equal(store.worker(workerId).status, 'running')
  assert.equal(store.worker(workerId).lease, 'lease-1', 'the DB lease stays owned by the live job')
  assert.equal(
    coordinatorTask.controller.signal.aborted,
    false,
    'a transient read fault must not abort the coordinator',
  )
  assert.equal(
    threatModelTask.controller.signal.aborted,
    false,
    'a transient read fault must not abort the running session',
  )
  assert.ok(
    events.some(
      e =>
        e.runId === runId && e.kind === 'run.wake_step_failed' && e.detail?.step === 'job_revoke',
    ),
    'the transient fault is reported as a job_revoke wake-step failure',
  )
  assert.equal(
    events.filter(e => e.kind === 'run.wake_step_failed' && e.detail?.step === 'coordinator_revoke')
      .length,
    2,
    'the coordinator and session checks report the fault instead of letting it escape the wake',
  )
})

test('clean twin: a real lease change still revokes the job in the same wake', t => {
  const { store, execution, internals, workerId, job, coordinatorTask } = setup(t)
  placeWorker(store, workerId, { status: 'waiting_approval' })
  placeWorker(store, workerId, { status: 'running', lease: 'lease-2' })

  execution.wake()

  assert.equal(job.controller.signal.aborted, true, 'a lost lease must abort the job')
  assert.equal(internals.active.has(workerId), false)
  assert.equal(coordinatorTask.controller.signal.aborted, false, 'the coordinator stays current')
})

test('clean twin: a deleted assignment row still revokes the job', t => {
  const { store, execution, internals, workerId, job, coordinatorTask } = setup(t)
  store.session.client.prepare('DELETE FROM assignments WHERE id = ?').run(workerId)

  execution.wake()

  assert.equal(job.controller.signal.aborted, true, 'a missing assignment must abort the job')
  assert.equal(internals.active.has(workerId), false)
  assert.equal(coordinatorTask.controller.signal.aborted, false, 'the coordinator stays current')
})

test('clean twin: a deleted run still aborts its job, coordinator and session', t => {
  const { store, execution, internals, runId, workerId, job, coordinatorTask, threatModelTask } =
    setup(t)
  const originalRun = store.run.bind(store)
  store.run = ((id: string) => {
    if (id === runId) throw new RunNotFoundError()
    return originalRun(id)
  }) as Store['run']

  execution.wake()

  assert.equal(job.controller.signal.aborted, true)
  assert.equal(internals.active.has(workerId), false)
  assert.equal(coordinatorTask.controller.signal.aborted, true)
  assert.equal(threatModelTask.controller.signal.aborted, true)
})
