/**
 * `Execution.wake()` runnable-run sweep: every run is driven through one per-run `wakeStep`, so a throw while driving
 * run A (a transient SQLite lock in `checkBudgetExceeded`, a synchronous `startThreatModel` spawn fault) is reported as
 * a structured `run.wake_step_failed` event on A, never aborts the wake pass, and run B still advances in the same
 * tick. Run A stays runnable (and its threat-model slot free) so the next wake retries it.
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

interface RecordedEvent {
  runId: string | null
  kind: string
  detail: Record<string, unknown> | undefined
}

interface WakeInternals {
  threatModeling: Map<string, unknown>
  spawnRunTask(
    runId: string,
    label: string,
    fn: unknown,
  ): { started: boolean; promise: Promise<void> }
}

function setup(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-wake-per-run-iso-'))
  const store = new Store(dir)
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Wake per-run isolation',
    seeds: ['http://127.0.0.1:9'],
    environment: 'local-lab',
  })
  const makeRun = (label: string) => {
    const { id } = store.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: `Per-run isolation ${label}`,
      sourceMode: 'public',
      capabilityTier: 1,
    } as Parameters<Store['createRun']>[0])
    placeRun(store, id, { phase: 'threat_model', status: 'running' })
    return id
  }
  const runA = makeRun('A')
  const runB = makeRun('B')
  store.runsWithPendingRetests = () => []
  store.runnable = () => [store.run(runA), store.run(runB)]

  const events: RecordedEvent[] = []
  const originalEvent = store.event.bind(store)
  store.event = ((...args: Parameters<Store['event']>) => {
    events.push({ runId: args[0], kind: args[1], detail: args[3] })
    return originalEvent(...args)
  }) as Store['event']

  const execution = new Execution(store, { deterministicOnly: true })
  const internals = execution as unknown as WakeInternals
  // Real `startThreatModel` runs; only the supervised spawn is stubbed (no session is launched in this fixture).
  const spawned: string[] = []
  const spawnFaults = new Set<string>()
  internals.spawnRunTask = runId => {
    if (spawnFaults.has(runId)) throw new Error('spawn refused: supervisor unavailable')
    spawned.push(runId)
    return { started: false, promise: Promise.resolve() }
  }

  t.after(async () => {
    await execution.stop()
    try {
      store.close()
    } catch {
      /* already closed */
    }
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  return { store, execution, internals, runA, runB, events, spawned, spawnFaults }
}

function wakeFailure(events: RecordedEvent[], runId: string) {
  return events.find(e => e.runId === runId && e.kind === 'run.wake_step_failed')
}

test('a checkBudgetExceeded lock fault on run A is isolated; run B advances in the same wake', async t => {
  const { store, execution, runA, runB, events, spawned } = setup(t)
  const originalBudget = store.checkBudgetExceeded.bind(store)
  let locked = true
  store.checkBudgetExceeded = ((id: string) => {
    if (id === runA && locked) throw new Error('database is locked')
    return originalBudget(id)
  }) as Store['checkBudgetExceeded']

  assert.doesNotThrow(() => execution.wake())

  assert.deepEqual(spawned, [runB], 'run B must still launch its threat model this tick')
  assert.equal(store.run(runA).status, 'running', 'a transient lock must never fail run A')
  assert.deepEqual(wakeFailure(events, runA)?.detail, {
    runId: runA,
    step: 'runnable_drive',
    errorClass: 'Error',
    error: 'database is locked',
  })
  assert.equal(wakeFailure(events, runB), undefined)

  locked = false
  execution.wake()
  assert.deepEqual(
    spawned,
    [runB, runA, runB],
    'run A is retried on the next wake once the lock clears',
  )
})

test('a startThreatModel fault on run A is isolated; run B advances and A stays retryable', async t => {
  const { store, execution, internals, runA, runB, events, spawned, spawnFaults } = setup(t)
  spawnFaults.add(runA)

  assert.doesNotThrow(() => execution.wake())

  assert.deepEqual(spawned, [runB], 'run B must still launch its threat model this tick')
  assert.equal(store.run(runA).status, 'running')
  assert.equal(internals.threatModeling.has(runA), false, 'a sync spawn fault must free the slot')
  const failure = wakeFailure(events, runA)
  assert.equal(failure?.detail?.step, 'runnable_drive')
  assert.equal(failure?.detail?.error, 'spawn refused: supervisor unavailable')

  spawnFaults.clear()
  execution.wake()
  assert.deepEqual(spawned, [runB, runA, runB], 'run A launches on the next wake')
})
