/**
 * Run-end lab teardown reads LabRunner's own per-run record (no shadow run-state copy): a run whose lab target
 * is live gets exactly one `stopLabTarget` when it ends, a run with no lab gets none, a boot still in flight is
 * left to its launcher, and `getLabTargetHandle` exposes the live handle while the run is running.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { Execution } from '../src/server/execution.ts'
import type { LabRunner, LabTargetHandle } from '../src/server/lab-runner.ts'
import { Store } from '../src/server/store.ts'
import type { Run } from '../src/server/store.ts'

interface LifecycleInternals {
  ensureRunActor(run: Run): unknown
}

function makeLabRunnerDouble() {
  const targets = new Map<string, LabTargetHandle>()
  const booting = new Set<string>()
  const stops: string[] = []
  const labRunner = {
    supervisor: { isBooting: (runId: string) => booting.has(runId) },
    getTarget: (runId: string) => targets.get(runId),
    async stopLabTarget(runId: string) {
      stops.push(runId)
      targets.delete(runId)
    },
    async stopAll() {
      targets.clear()
    },
    async recoverOnStartup() {
      return []
    },
  } as unknown as LabRunner
  const launch = (runId: string) => {
    const handle = {
      runId,
      targetId: `${runId}:web`,
      origin: 'http://127.0.0.1:9',
    } as LabTargetHandle
    targets.set(runId, handle)
    return handle
  }
  return { labRunner, launch, booting, stops }
}

function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-run-end-lab-'))
  const store = new Store(dir)
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Run-end lab teardown',
    seeds: ['https://lab-teardown.example.test'],
    environment: 'public',
  })
  store.runsWithPendingRetests = () => []
  store.runnable = () => []
  const lab = makeLabRunnerDouble()
  const execution = new Execution(store, { labRunner: lab.labRunner })
  const internals = execution as unknown as LifecycleInternals
  const startRun = () => {
    const { id } = store.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Tear down the lab target when the run ends',
      sourceMode: 'public',
      capabilityTier: 2,
    } as Parameters<Store['createRun']>[0])
    store.updateRun(id, { phase: 'investigation', status: 'running' })
    const run = store.run(id)
    internals.ensureRunActor(run)
    return run.id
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
  return { execution, lab, startRun }
}

test('a run that started a lab exposes its handle while live and stops it exactly once on run end', async t => {
  const { execution, lab, startRun } = setup(t)
  const runId = startRun()
  const handle = lab.launch(runId)
  assert.equal(execution.getLabTargetHandle(runId), handle)

  await execution.disposeRun(runId, { terminalState: 'completed', reason: 'run complete' })
  await execution.disposeRun(runId, { terminalState: 'completed', reason: 'repeat dispose' })

  assert.deepEqual(lab.stops, [runId])
  assert.equal(execution.getLabTargetHandle(runId), undefined)
})

test('clean twin: a run that never started a lab triggers no lab stop', async t => {
  const { execution, lab, startRun } = setup(t)
  const runId = startRun()
  assert.equal(execution.getLabTargetHandle(runId), undefined)

  await execution.disposeRun(runId, { terminalState: 'completed', reason: 'run complete' })

  assert.deepEqual(lab.stops, [])
})

test('a lab boot still in flight at run end is left to its launcher (no stop mid-boot)', async t => {
  const { execution, lab, startRun } = setup(t)
  const runId = startRun()
  lab.launch(runId)
  lab.booting.add(runId)

  await execution.disposeRun(runId, { terminalState: 'canceled', reason: 'run stopped' })

  assert.deepEqual(lab.stops, [])
})

test('a run with a live lab but no run actor still stops the lab once on disposal', async t => {
  const { execution, lab } = setup(t)
  const runId = `run-${randomUUID()}`
  lab.launch(runId)

  await execution.disposeRun(runId, { terminalState: 'canceled', reason: 'run unavailable' })

  assert.deepEqual(lab.stops, [runId])
})
