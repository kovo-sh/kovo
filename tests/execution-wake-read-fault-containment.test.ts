/**
 * `Execution.wake()` tracked-run sweep: only a typed missing-run lookup may evict a run's capability vault and
 * dispose its actor. Any other read fault (here: the liveness scan's approval-lease read) on a live run is reported
 * as a structured `run.wake_step_failed` event and leaves the actor, vault and session untouched.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { RunNotFoundError } from '../src/server/core/ports/oob-drain.ts'
import { Execution } from '../src/server/execution.ts'
import { RunAbortError } from '../src/server/run-context.ts'
import type { Run } from '../src/server/store.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'

interface WakeInternals {
  capabilityVaults: Map<string, unknown>
  actors: Map<string, { isDisposed: boolean; isTerminal: boolean }>
  ensureRunActor(run: Run): unknown
  scheduleRunDisposal(runId: string, terminalState: string, reason: string): Promise<unknown>
}

interface RecordedEvent {
  runId: string | null
  kind: string
  detail: Record<string, unknown> | undefined
}

function setup(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-wake-read-fault-'))
  const store = new Store(dir)
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Wake read fault containment',
    seeds: ['http://127.0.0.1:9'],
    environment: 'local-lab',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Keep live runs alive across transient wake read faults',
    sourceMode: 'public',
    capabilityTier: 2,
  } as Parameters<Store['createRun']>[0])
  store.updateRun(runId, { phase: 'investigation', status: 'running' })
  const run = store.run(runId)

  // Keep the sweep scoped to the tracked-run loop: no retest dispatch, no runnable-run driving.
  store.runsWithPendingRetests = () => []
  store.runnable = () => []

  const events: RecordedEvent[] = []
  const originalEvent = store.event.bind(store)
  store.event = ((...args: Parameters<Store['event']>) => {
    events.push({ runId: args[0], kind: args[1], detail: args[3] })
    return originalEvent(...args)
  }) as Store['event']

  const execution = new Execution(store)
  const internals = execution as unknown as WakeInternals
  internals.ensureRunActor(run)
  execution.capabilityVaultFor(runId)

  const disposals: Array<{ runId: string; reason: string }> = []
  const originalDispose = internals.scheduleRunDisposal.bind(execution)
  internals.scheduleRunDisposal = (id, terminalState, reason) => {
    disposals.push({ runId: id, reason })
    return originalDispose(id, terminalState, reason)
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
  return { store, execution, internals, runId, events, disposals }
}

test('a non-lookup read fault in the wake sweep keeps the live run, its actor and its vault', async t => {
  const { store, execution, internals, runId, events, disposals } = setup(t)
  const actor = internals.actors.get(runId)
  assert.ok(actor, 'fixture must start with a live run actor')
  store.listApprovalLeases = () => {
    throw new Error('database is locked')
  }

  execution.wake()

  assert.deepEqual(disposals, [], 'a liveness read fault must never schedule run disposal')
  assert.equal(internals.actors.get(runId), actor, 'the live actor must stay registered')
  assert.equal(actor.isDisposed, false)
  assert.equal(actor.isTerminal, false)
  assert.equal(internals.capabilityVaults.has(runId), true, 'persona custody must not be evicted')
  assert.equal(store.run(runId).status, 'running')
  const failure = events.find(e => e.kind === 'run.wake_step_failed')
  assert.ok(failure, 'the read fault must surface as a structured wake-step event')
  assert.equal(failure.runId, runId)
  assert.deepEqual(failure.detail, {
    runId,
    step: 'liveness',
    errorClass: 'Error',
    error: 'database is locked',
  })
})

test('a missing-run lookup still evicts the vault and disposes the actor', async t => {
  const { store, execution, internals, runId, events, disposals } = setup(t)
  const originalRun = store.run.bind(store)
  store.run = ((id: string) => {
    if (id === runId) throw new RunNotFoundError()
    return originalRun(id)
  }) as Store['run']

  execution.wake()

  assert.deepEqual(disposals, [{ runId, reason: 'run unavailable' }])
  assert.equal(internals.capabilityVaults.has(runId), false, 'a deleted run must lose its vault')
  await Promise.allSettled([
    ...(
      execution as unknown as { disposingRuns: Map<string, Promise<unknown>> }
    ).disposingRuns.values(),
  ])
  assert.equal(internals.actors.has(runId), false, 'a deleted run must lose its actor')
  assert.equal(
    events.some(e => e.kind === 'run.wake_step_failed'),
    false,
  )
})

test('a non-not-found run lookup fault is reported without disposal', async t => {
  const { store, execution, internals, runId, events, disposals } = setup(t)
  const originalRun = store.run.bind(store)
  store.run = ((id: string) => {
    if (id === runId) throw new SyntaxError('Unexpected token in JSON at position 3')
    return originalRun(id)
  }) as Store['run']

  execution.wake()

  assert.deepEqual(disposals, [])
  assert.equal(internals.capabilityVaults.has(runId), true)
  assert.ok(internals.actors.get(runId))
  const failure = events.find(e => e.kind === 'run.wake_step_failed')
  assert.equal(failure?.detail?.step, 'run_lookup')
  assert.equal(failure?.detail?.errorClass, 'SyntaxError')
})

test('the wake after a stop aborts the run task with the reason carrying the drain window', async t => {
  const { store, execution, runId } = setup(t)
  const run = store.run(runId)
  const controller = new AbortController()
  const task = { controller, goalRevision: run.goalRevision, scopeRevision: run.scopeRevision }
  execution.threatModeling.set(runId, task)
  let finish = (): void => undefined
  const work = new Promise<void>(resolve => {
    finish = resolve
  })
  execution.spawnRunTask(runId, 'run-session', () => work, { controller })
  store.command({ requestId: randomUUID(), runId, action: 'stop' })

  execution.wake()

  const reason: unknown = controller.signal.reason
  assert.ok(reason instanceof RunAbortError, 'a bare abort would leave the deadline review unbound')
  let expired = false
  reason.drainWindow.hold(() => {
    expired = true
    finish()
  })
  const report = await execution.disposeRun(runId)
  assert.equal(expired, true, 'the window of the run being disposed ended the hold')
  assert.equal(report?.tasksTimedOut, 0, 'the drain waited for the teardown behind the hold')
})
