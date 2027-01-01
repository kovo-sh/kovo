/**
 * PROOF, fails on purpose: an emergency stop must leave the workers of a run as a pause does. Real `Execution`, `Store`,
 * commands, coding swarm and `GlobalKillSwitch`, tripped with what `POST /api/ops/kill-switch` passes; the model, the target
 * and the worker container are scripted.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { Execution, type ExecutionOptions } from '../src/server/execution.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { withLabExclusiveLease } from '../src/server/runtime/lab/lab-exclusive-lease.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import type { Store } from '../src/server/store.ts'
import { patchRunWithLab } from './helpers/held-patch-run.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { withEnv } from './helpers/with-env.ts'
import { simWorkerBackend } from './sim/sim-engine-exec.ts'
import { setupApprovedRun, startHttpFixture } from './v4-tier-helpers.ts'

/** A real scan of a loopback app, without accounts or a browser (tier 1). Its model never answers. */
async function heldScan(t: TestContext) {
  // First of all teardowns: what runs on the store stops, then the store closes.
  const engines: Execution[] = []
  const { store } = realRunStore(close =>
    t.after(async () => {
      for (const engine of engines) await engine.stop()
      close()
    }),
  )
  const engineOn = (options: ExecutionOptions) => {
    const engine = new Execution(store, { backend: simWorkerBackend(), ...options })
    engines.push(engine)
    return engine
  }
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  t.after(() => env[Symbol.dispose]())
  const app = await startHttpFixture(t, (_req, _body, res) => res.end('ok'))
  const asked = Promise.withResolvers<void>()
  const model = await startHttpFixture(t, () => asked.resolve())
  await saveModelProfile(
    {
      ...{ name: 'M', model: 'm', protocol: 'responses', key: 'sk-held-scan-12345678' },
      endpoint: `${model.origin}/v1`,
      ...{ priority: 100, enabled: true, contextWindow: 128_000, maxTokens: 4096 },
      ...{ thinkingLevel: 'low', roleAffinity: 'any' },
      ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 },
    },
    store,
    { skipConnectionCheck: true },
  )
  const { runId } = await setupApprovedRun(store, { seeds: [app.origin], tier: 1 })
  return {
    ...{ store, runId, engineOn },
    asked: asked.promise,
  }
}

/** Resolves with the next event of this kind. */
const next = (store: Store, runId: string, kind: RegExp) =>
  new Promise<void>(resolve => {
    store.onRunEvent(runId, event => {
      if (kind.test(event.kind)) resolve()
    })
  })

const TRIP = { reason: 'incident', trippedBy: 'operator:http', tenantId: null }

/** A scan whose worker is at work, stopped by `how`: whether the worker still counts as running right then, and what the run reported. */
async function stopScan(t: TestContext, how: 'kill switch' | 'pause') {
  const { store, runId, asked, engineOn } = await heldScan(t)
  const killSwitch = new GlobalKillSwitch()
  const runtime = getAppRuntime({ dataDir: store.directory, store, killSwitch })
  await engineOn({ runtime }).start()
  await asked
  const worker = store.workerList(runId).find(w => w.status === 'running')!
  const closed = next(store, runId, /^seam\.session\.closed$/)
  if (how === 'pause') store.command({ requestId: randomUUID(), runId, action: 'pause' })
  else killSwitch.trip(TRIP)
  assert.equal(store.run(runId).status, 'paused')
  const stillRunning = store.worker(worker.id).status === 'running'
  await closed
  const violations = store
    .eventsAfter(runId, 0)
    .filter(event => event.kind === 'run.invariant_violation')
    .map(event => event.detail.code)
  return { stillRunning, violations }
}

test('a tripped kill switch stops the worker with its run', async t => {
  assert.deepEqual(await stopScan(t, 'kill switch'), { stillRunning: false, violations: [] })
})

test('normal: a pause stops the worker with its run', async t => {
  assert.deepEqual(await stopScan(t, 'pause'), { stillRunning: false, violations: [] })
})

/** A Verify Fix that waits for the lab, stopped by `how`; then the operator lets the run go on. Returns how it ended. */
async function stopVerifyFix(t: TestContext, how: 'kill switch' | 'pause') {
  const ctx = await patchRunWithLab(t, { status: 'paused', phase: 'investigation' })
  const { store, execution, runId, findingId } = ctx
  store.updateRun(runId, { phase0CompletedAt: Date.now() }) // the run has a finding: its mapping is over
  const lab = Promise.withResolvers<void>()
  const trial = withLabExclusiveLease(runId, 'patch_trial', () => lab.promise)
  t.after(() => lab.resolve())
  const { killSwitch } = execution.runtime
  t.after(() => void killSwitch.reset({ resetBy: 'test' }))
  const send = (action: 'pause' | 'resume') =>
    store.command({ requestId: randomUUID(), runId, action })

  store.command({ requestId: randomUUID(), runId, action: 'retest_finding', findingId })
  const { id } = store.workerList(runId).find(w => w.phase === 'retest')!
  send('resume')
  const waits = next(store, runId, /^verify_fix\.retest_waiting_on_patch_trial$/)
  execution.wake()
  await waits
  assert.equal(store.worker(id).status, 'running')

  if (how === 'pause') send('pause')
  else killSwitch.trip(TRIP)
  execution.wake()
  await Promise.all(execution.maintenanceTasks)
  lab.resolve()
  await trial
  killSwitch.reset({ resetBy: 'operator:http' })
  send('resume')
  const settled = Promise.withResolvers<void>()
  const look = () => {
    if (!['queued', 'running'].includes(store.worker(id).status)) settled.resolve()
  }
  store.onRunEvent(runId, look)
  await execution.start()
  look()
  await settled.promise
  return store.worker(id).status
}

test('a Verify Fix cut off by the kill switch runs again when the run goes on', async t => {
  assert.equal(await stopVerifyFix(t, 'kill switch'), 'complete')
})

test('normal: a Verify Fix cut off by a pause runs again when the run goes on', async t => {
  assert.equal(await stopVerifyFix(t, 'pause'), 'complete')
})
