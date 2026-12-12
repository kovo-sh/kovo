/**
 * Rung-1 (<5s, no network): one live threat-model task per run. A task that ignores abort past the disposal drain cap
 * must not, when it finally settles, evict the slot its resumed successor holds — otherwise the next wake starts a
 * third coordinator task beside the live successor (two sessions on one run).
 *
 * Clean twin: an ordinary pause -> resume handoff (no timed-out drain) keeps exactly one successor.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import { Store, type Run } from '../src/server/store.ts'
import { createStubWorkerBackend } from './sim/flight-sim.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'

const settle = (): Promise<void> => new Promise(resolve => setImmediate(resolve))
async function waitUntil(cond: () => boolean, timeoutMs = 3_000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (!cond()) {
    if (Date.now() > deadline) throw new Error('waitUntil timed out')
    await new Promise(resolve => setTimeout(resolve, 5))
  }
}

type SlotTask = { controller: AbortController }
type Internals = {
  reconPlanner: { prepareRunForV9: (run: Run) => Promise<unknown> }
  startThreatModel: (run: Run, profiles: readonly unknown[]) => void
  threatModeling: Map<string, SlotTask>
  timedOutActors: Map<string, unknown>
  disposeRun: (runId: string, opts: { timeoutMs?: number; reason?: string }) => Promise<unknown>
  wake: () => void
}

/** Each Phase-0 call blocks (ignoring abort) until released, then rejects like an aborted session unwinding. */
type Session = { release: () => void; settled: boolean }

async function harness(t: TestContext) {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-tm-slot-'))
  const storage = new Store(dataDir)
  const runtime = getAppRuntime({ dataDir, store: storage })
  const { runId } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: ['https://tm-slot.example.test'],
    tier: 2,
    budgetRequests: 10,
  })
  storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
  const exec = new Execution(storage, {
    broker: new RequestBroker(),
    backend: createStubWorkerBackend(),
    runtime,
    deterministicOnly: true,
  })
  const internals = exec as unknown as Internals
  const sessions: Session[] = []
  internals.reconPlanner.prepareRunForV9 = () =>
    new Promise((_resolve, reject) => {
      const s: Session = {
        settled: false,
        release: () => {
          s.settled = true
          reject(new Error('session unwound'))
        },
      }
      sessions.push(s)
    })
  t.after(async () => {
    for (const s of sessions) if (!s.settled) s.release()
    await settle()
    await stopExecution(exec as never).catch(() => undefined)
    await runtime.dispose({ timeoutMs: 1_000 }).catch(() => undefined)
    try {
      storage.close()
    } catch {
      /* already closed */
    }
    rmSync(dataDir, { recursive: true, force: true })
  })
  const live = () => sessions.filter(s => !s.settled).length
  return { storage, runId, internals, sessions, live }
}

test('a threat-model task outliving its timed-out disposal does not evict the resumed successor slot', async t => {
  const { storage, runId, internals, sessions, live } = await harness(t)
  internals.startThreatModel(storage.run(runId), [])
  await waitUntil(() => sessions.length === 1)

  // Kill switch / stop: pause + dispose with a short drain cap; task1 ignores abort and outlives the drain.
  storage.updateRun(runId, { status: 'paused' })
  await internals.disposeRun(runId, { timeoutMs: 50, reason: 'kill switch tripped' })
  assert.equal(internals.timedOutActors.has(runId), true, 'task1 lingers past the drain cap')

  // Operator resume: the wake starts a successor (task2).
  storage.updateRun(runId, { status: 'running' })
  internals.wake()
  await waitUntil(() => sessions.length === 2)
  const successor = internals.threatModeling.get(runId)
  assert.ok(successor, 'the successor holds the threat-model slot')

  // task1 finally settles; its finally + scheduled wake must leave the successor as the sole owner.
  sessions[0]!.release()
  for (let i = 0; i < 10; i++) await settle()
  await new Promise(resolve => setTimeout(resolve, 50))

  const observed = `started=${sessions.length} live=${live()}`
  assert.equal(
    sessions.length,
    2,
    `no third threat-model task starts beside the live successor (${observed})`,
  )
  assert.equal(live(), 1, `exactly one live threat-model session drives the run (${observed})`)
  assert.equal(
    internals.threatModeling.get(runId) === successor,
    true,
    'the settled predecessor must not evict the live successor slot',
  )
})

test('clean twin: a pause -> resume handoff without a timed-out drain keeps exactly one successor', async t => {
  const { storage, runId, internals, sessions, live } = await harness(t)
  internals.startThreatModel(storage.run(runId), [])
  await waitUntil(() => sessions.length === 1)

  storage.updateRun(runId, { status: 'paused' })
  internals.wake() // aborts the non-current task1; it keeps its slot while unwinding
  storage.updateRun(runId, { status: 'running' })
  internals.wake()
  await settle()
  assert.equal(sessions.length, 1, 'no successor starts while the predecessor still holds the slot')

  sessions[0]!.release()
  await waitUntil(() => sessions.length === 2)
  for (let i = 0; i < 10; i++) await settle()
  await new Promise(resolve => setTimeout(resolve, 50))

  assert.equal(sessions.length, 2)
  assert.equal(live(), 1)
  assert.ok(internals.threatModeling.get(runId), 'the successor holds the slot')
})
