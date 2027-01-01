/**
 * `Execution.wake()` runnable-run sweep: every run is driven through one per-run `wakeStep`, so a throw while driving
 * run A (a transient SQLite lock in `checkBudgetExceeded`, a synchronous `startThreatModel` spawn fault) is reported as
 * a structured `run.wake_step_failed` event on A, never aborts the wake pass, and run B still advances in the same
 * tick. Run A stays runnable (and its threat-model slot free) so the next wake retries it.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { Execution } from '../src/server/execution.ts'
import type { Run } from '../src/server/store.ts'
import { Store } from '../src/server/store.ts'
import { mountSourceRepo } from './helpers/source-repo.ts'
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
  const dir = mkdtempSync(join(tmpdir(), 'kovo-wake-per-run-iso-'))
  const store = new Store(dir)
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Wake per-run isolation',
    seeds: ['http://127.0.0.1:9'],
    environment: 'local-lab',
  })
  const repoDir = mountSourceRepo(dir, project.id)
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
  })
  return {
    ...{ store, execution, internals, runA, runB, events, spawned, spawnFaults },
    ...{ dir, repoDir, projectId: project.id },
  }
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

const refusal = (events: RecordedEvent[], runId: string) =>
  events.find(e => e.runId === runId && e.kind === 'threat_model.failed')?.detail?.code

test('a run without readable source fails before it starts; its project stays and can scan once it has source', async t => {
  const { store, execution, dir, repoDir, projectId, runA, runB, events, spawned } = setup(t)
  const only = (id: string) => void (store.runnable = () => [store.run(id)])

  only(runA)
  rmSync(repoDir, { recursive: true })
  execution.wake()
  assert.equal(store.run(runA).status, 'failed')
  assert.equal(refusal(events, runA), 'source_missing')
  assert.deepEqual(spawned, [])

  assert.equal(store.project(projectId).name, 'Wake per-run isolation', 'the draft project is kept')
  mountSourceRepo(dir, projectId)
  only(runB)
  execution.wake()
  assert.deepEqual(spawned, [runB])
  assert.equal(store.run(runB).status, 'running')
})

test('a checkout that is empty, holds only .git or cannot be listed is no source', async t => {
  const { store, execution, repoDir, runA, runB, events, spawned } = setup(t)
  rmSync(repoDir, { recursive: true })
  mkdirSync(join(repoDir, '.git'), { recursive: true })
  store.runnable = () => [store.run(runA)]
  execution.wake()
  assert.equal(refusal(events, runA), 'source_missing')

  // root lists any directory, so the unreadable case needs an ordinary user.
  if (process.getuid?.() !== 0) {
    chmodSync(repoDir, 0o000)
    store.runnable = () => [store.run(runB)]
    execution.wake()
    chmodSync(repoDir, 0o700)
    assert.equal(refusal(events, runB), 'source_unreadable')
  }
  assert.deepEqual(spawned, [])
})

test('a run with a target outside this computer and its labs fails before it starts', async t => {
  for (const origin of ['https://app-a.example', 'http://10.0.0.5:8080', 'http://192.168.1.9']) {
    const { store, execution, runA, runB, events, spawned } = setup(t)
    const asset = { id: randomUUID(), origin, source: 'Project seed', thirdParty: false }
    store.updateRun(runA, { candidates: [asset], approved: [asset.id] })
    execution.wake()
    assert.equal(store.run(runA).status, 'failed', origin)
    assert.equal(refusal(events, runA), 'target_not_local_lab', origin)
    assert.deepEqual(spawned, [runB], 'the lab run beside it starts')
  }
})

test('source that goes away after the wake still stops the run before Phase 0', async t => {
  const { store, execution, internals, repoDir, runA, events } = setup(t)
  store.runnable = () => [store.run(runA)]
  let prepared = false
  execution.reconPlanner.prepareRunForV9 = async () => {
    prepared = true
    throw new Error('Phase 0 started')
  }
  let task: Promise<void> = Promise.resolve()
  internals.spawnRunTask = (_runId, _label, fn) => {
    rmSync(repoDir, { recursive: true })
    task = (fn as (signal: AbortSignal) => Promise<void>)(new AbortController().signal)
    return { started: true, promise: task }
  }
  execution.wake()
  await task
  assert.equal(prepared, false)
  assert.equal(store.run(runA).status, 'failed')
  assert.ok(events.some(e => e.runId === runA && e.kind === 'threat_model.failed'))
})
