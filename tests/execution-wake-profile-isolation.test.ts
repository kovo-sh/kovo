/**
 * `Execution.wake()` runnable-run sweep: a `RuntimeModelProfileError` (no usable model profile on the attached store)
 * fails only runs whose current phase launches an LLM session. Runs in non-LLM phases (verification) stay running,
 * receive a structured `run.wake_step_failed` event, and never get an empty profile set pinned as effective config.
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
  startThreatModel(run: Run, profiles: readonly unknown[]): void
  driveVerification(run: Run): void
}

function setup(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-wake-profile-iso-'))
  const store = new Store(dir)
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Wake profile isolation',
    seeds: ['http://127.0.0.1:9'],
    environment: 'local-lab',
  })
  const makeRun = (phase: Run['phase']) => {
    const { id } = store.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: `Profile isolation ${phase}`,
      sourceMode: 'public',
      capabilityTier: 1,
    } as Parameters<Store['createRun']>[0])
    placeRun(store, id, { phase, status: 'running' })
    return id
  }
  const threatRunId = makeRun('threat_model')
  const verifyRunId = makeRun('verification')

  store.runsWithPendingRetests = () => []
  const events: RecordedEvent[] = []
  const originalEvent = store.event.bind(store)
  store.event = ((...args: Parameters<Store['event']>) => {
    events.push({ runId: args[0], kind: args[1], detail: args[3] })
    return originalEvent(...args)
  }) as Store['event']

  const execution = new Execution(store)
  const internals = execution as unknown as WakeInternals
  const launched: string[] = []
  internals.startThreatModel = run => void launched.push(run.id)
  const driven: string[] = []
  internals.driveVerification = run => void driven.push(run.id)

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
  return { store, execution, threatRunId, verifyRunId, events, launched, driven }
}

test('a runtime profile error fails only the LLM-phase run; the verification run keeps driving', async t => {
  const { store, execution, threatRunId, verifyRunId, events, launched, driven } = setup(t)

  execution.wake()

  assert.equal(store.run(threatRunId).status, 'failed', 'the threat-model run cannot proceed')
  assert.ok(
    events.some(e => e.runId === threatRunId && e.kind === 'v9.option7.unconfigured'),
    'the LLM-phase failure keeps its structured unconfigured event',
  )
  assert.deepEqual(launched, [], 'no threat-model session starts without profiles')

  assert.equal(store.run(verifyRunId).status, 'running', 'the verification run must survive')
  assert.deepEqual(driven, [verifyRunId], 'verification is still driven in the same wake pass')
  assert.equal(
    events.some(e => e.runId === verifyRunId && e.kind === 'v9.option7.unconfigured'),
    false,
  )
  const failure = events.find(e => e.runId === verifyRunId && e.kind === 'run.wake_step_failed')
  assert.ok(failure, 'the profile fault is surfaced on the verification run')
  assert.equal(failure.detail?.step, 'runtime_profiles')
  assert.equal(failure.detail?.errorClass, 'RuntimeModelProfileError')
  assert.equal(
    events.some(e => e.runId === verifyRunId && e.kind === 'run.effective_config'),
    false,
    'an unresolved profile set must not be pinned as effective config',
  )
})

test('a non-LLM-phase run alone is never failed by a runtime profile error', async t => {
  const { store, execution, threatRunId, verifyRunId, driven } = setup(t)
  placeRun(store, threatRunId, { status: 'paused' })

  execution.wake()
  execution.wake()

  assert.equal(store.run(verifyRunId).status, 'running')
  assert.deepEqual(driven, [verifyRunId, verifyRunId])
})
