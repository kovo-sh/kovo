/**
 * A completed run hosts its Zero-LLM Verify Fix retests on its settled `completed` RunActor. Queuing a second retest
 * while the first one is in flight must never reset (dispose with `canceled`) that actor: the reset aborts every task
 * the actor supervises, killing the in-flight retest.
 * A genuinely stale terminal actor (that of a run which was stopped or failed) is still reset exactly as before. A completed
 * run never leaves that state, so its `completed` actor cannot come to belong to another one.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { Execution } from '../src/server/execution.ts'
import type { Run } from '../src/server/store.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { placeRun } from './helpers/place-run.ts'

function setup(
  t: TestContext,
  persisted: { status: 'complete' | 'stopped' | 'failed'; phase: Run['phase'] },
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-wake-retest-host-'))
  const store = new Store(dir)
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Wake retest host',
    seeds: ['http://127.0.0.1:9'],
    environment: 'local-lab',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Retest host',
    sourceMode: 'public',
    capabilityTier: 1,
  } as Parameters<Store['createRun']>[0])
  // The actor is created once the run has ended, so it starts in the terminal state of that end.
  placeRun(store, runId, persisted)
  const execution = new Execution(store, { deterministicOnly: true })
  const actor = execution.ensureRunActor(runId)
  const ended = { complete: 'completed', stopped: 'canceled', failed: 'failed' } as const
  assert.equal(actor.state, ended[persisted.status])
  store.runnable = () => []
  store.runsWithPendingRetests = () => [store.run(runId)]
  store.workerList = () => []
  // The in-flight retest's persisted row: running under its lease, so `authorize` keeps the job active.
  const originalWorker = store.worker.bind(store)
  store.worker = ((id: string) =>
    id === 'retest-a'
      ? ({ id, runId, phase: 'retest', status: 'running', lease: null } as ReturnType<
          Store['worker']
        >)
      : originalWorker(id)) as Store['worker']

  // The first retest is in flight on the actor.
  let retestAborted = false
  const inflight = actor.spawn('retest:a', signal => {
    return new Promise<void>(resolve => {
      signal.addEventListener('abort', () => {
        retestAborted = true
        resolve()
      })
    })
  })
  assert.equal(inflight.started, true)
  const controller = new AbortController()
  const retestScope = new DisposableStack()
  const assignment = { id: 'retest-a', runId, phase: 'retest', lease: null, sourceOrigins: [] }
  execution.active.admit(
    retestScope,
    { assignment } as unknown as Parameters<typeof execution.active.admit>[1],
    [],
    { controller, holdsWorkerSlot: true },
  )

  const disposals: string[] = []
  const originalDispose = execution.disposeRun.bind(execution)
  execution.disposeRun = (id, options = {}) => {
    disposals.push(options.reason ?? '')
    return originalDispose(id, options)
  }

  t.after(async () => {
    retestScope.dispose()
    await execution.stop()
    try {
      store.close()
    } catch {
      /* already closed */
    }
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  return { execution, runId, actor, disposals, aborted: () => retestAborted }
}

test('a queued retest on a completed run never resets the actor hosting an in-flight retest', async t => {
  const { execution, runId, actor, disposals, aborted } = setup(t, {
    phase: 'complete',
    status: 'complete',
  })

  execution.wake()
  await new Promise(resolve => setImmediate(resolve))

  assert.deepEqual(
    disposals,
    [],
    'no disposal may be scheduled while a retest runs on the settled actor',
  )
  assert.equal(aborted(), false, 'the in-flight retest must keep running')
  // The next retest spawn reuses the same settled actor instead of scheduling a stale-actor disposal.
  assert.equal(execution.ensureRunActor(runId), actor)
  assert.deepEqual(disposals, [])
})

test('clean twin: a run stopped mid-verification still resets its terminal actor', async t => {
  const { execution, disposals } = setup(t, { phase: 'verification', status: 'stopped' })

  execution.wake()
  await new Promise(resolve => setImmediate(resolve))

  assert.ok(disposals.length > 0, "a stopped run's stale terminal actor is disposed")
})

test('clean twin: a failed run never reuses its terminal actor', t => {
  const { execution, runId, actor, disposals } = setup(t, {
    phase: 'investigation',
    status: 'failed',
  })

  assert.equal(execution.ensureRunActor(runId), actor)
  assert.deepEqual(disposals, ['dispose stale actor'])
})
