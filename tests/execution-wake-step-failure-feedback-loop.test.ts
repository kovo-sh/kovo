/**
 * A wake-step fault that persists (here: no usable model profile on a verification run) is recorded as
 * `run.wake_step_failed`. Recording it must not wake the scheduler again: that would repeat the same failing pass on
 * the microtask queue forever and starve every timer and socket in the process.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setImmediate as nextMacrotask } from 'node:timers/promises'
import { test, type TestContext } from 'node:test'
import { Execution } from '../src/server/execution.ts'
import type { Run } from '../src/server/store.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { placeRun } from './helpers/place-run.ts'

/** Unsubscribes a looping scheduler so a regression fails the assertion instead of hanging the process. */
const LOOP_ESCAPE_PASSES = 50

async function setup(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-wake-feedback-'))
  const store = new Store(dir)
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Wake feedback loop',
    seeds: ['http://127.0.0.1:9'],
    environment: 'local-lab',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Settle after one external wake',
    sourceMode: 'public',
    capabilityTier: 1,
  } as Parameters<Store['createRun']>[0])
  placeRun(store, runId, { phase: 'verification', status: 'running' })

  const execution = new Execution(store)
  const internals = execution as unknown as { driveVerification(run: Run): void }
  internals.driveVerification = () => undefined

  // Drain the fixture's own events first, so any loop starts inside the measured window. Then attach the production
  // subscription (`startScheduler`), without its timers and relay binds.
  await nextMacrotask()
  const unsubscribe = store.onWake(() => execution.scheduleWake())
  let passes = 0
  const wake = execution.wake.bind(execution)
  execution.wake = () => {
    passes += 1
    if (passes >= LOOP_ESCAPE_PASSES) unsubscribe()
    wake()
  }

  t.after(async () => {
    unsubscribe()
    await execution.stop()
    store.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })

  const failures = () =>
    store.eventsAfter(runId, 0, 1000).filter(e => e.kind === 'run.wake_step_failed')
  /** Passes run before the microtask queue drains and the event loop turns twice. */
  const passesDuring = async (act: () => void) => {
    const before = passes
    act()
    await nextMacrotask()
    await nextMacrotask()
    return passes - before
  }
  return { store, execution, internals, runId, failures, passesDuring }
}

test('a persistent wake-step fault settles after one external wake and is still recorded', async t => {
  const { store, execution, runId, failures, passesDuring } = await setup(t)
  const streamed: string[] = []
  t.after(store.onRunEvent(runId, event => void streamed.push(event.kind)))

  const passes = await passesDuring(() => execution.scheduleWake())

  assert.ok(
    passes >= 1 && passes <= 2,
    `expected one external wake to settle, saw ${passes} passes`,
  )
  const [failure] = failures()
  assert.ok(failure, 'the fault is recorded on the run')
  assert.equal(failure.detail.step, 'runtime_profiles')
  assert.equal(failure.detail.errorClass, 'RuntimeModelProfileError')
  assert.ok(streamed.includes('run.wake_step_failed'), 'run subscribers still receive the fault')
  assert.equal(store.run(runId).status, 'running')
})

test('a fault whose message differs on every pass does not loop either', async t => {
  const { execution, internals, failures, passesDuring } = await setup(t)
  let attempt = 0
  internals.driveVerification = () => {
    throw new Error(`transient fault ${(attempt += 1)}`)
  }

  const passes = await passesDuring(() => execution.scheduleWake())

  assert.ok(
    passes >= 1 && passes <= 2,
    `expected one external wake to settle, saw ${passes} passes`,
  )
  assert.ok(failures().some(e => e.detail.step === 'runnable_drive'))
})

test('a genuine event still wakes the scheduler while the fault persists', async t => {
  const { store, execution, runId, failures, passesDuring } = await setup(t)
  await passesDuring(() => execution.scheduleWake())
  const recorded = failures().length

  const passes = await passesDuring(() => {
    store.event(runId, 'run.note', 'State changed.')
  })

  assert.equal(passes, 1, 'the new event triggers exactly one retry')
  assert.equal(failures().length, recorded + 1, 'the retry reports the fault again')
})
