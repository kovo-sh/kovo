/**
 * Rung-1 (<5s, no network): one live persona-auth task per run. A persona-auth task whose login ignores abort past the
 * disposal drain cap must not, when it finally settles, tear down its resumed successor's refreshers
 * (`stopRunRefreshers(runId)` is run-keyed) or evict the successor's `runAuthInFlight` slot — otherwise the next wake
 * starts a concurrent persona-auth task beside the live successor.
 *
 * Clean twin: an ordinary persona-auth task that settles while it still owns the slot frees it and records the key.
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

type Internals = {
  personaAuth: {
    startRunRefreshers: (...args: unknown[]) => Promise<unknown>
    stopRunRefreshers: (runId: string) => void
  }
  ensureRunPersonasAuthenticated: (run: Run) => void
  startThreatModel: (run: Run, profiles: readonly unknown[]) => void
  runAuthInFlight: Map<string, AbortController>
  runAuthStarted: Map<string, string>
  timedOutActors: Map<string, unknown>
  disposeRun: (runId: string, opts: { timeoutMs?: number; reason?: string }) => Promise<unknown>
}

/** One persona login per `startRunRefreshers` call; it ignores abort until released (resolve or reject). */
type Login = { signal: AbortSignal; settled: boolean; resolve: () => void; reject: () => void }

async function harness(t: TestContext) {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-auth-slot-'))
  const storage = new Store(dataDir)
  const runtime = getAppRuntime({ dataDir, store: storage })
  const { runId } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: ['https://auth-slot.example.test'],
    tier: 2,
    budgetRequests: 10,
  })
  storage.updateRun(runId, { status: 'running', phase: 'investigation' })
  const exec = new Execution(storage, {
    broker: new RequestBroker(),
    backend: createStubWorkerBackend(),
    runtime,
    deterministicOnly: true,
  })
  const internals = exec as unknown as Internals
  internals.startThreatModel = () => undefined // keep scheduled wakes off the lane under test
  const logins: Login[] = []
  internals.personaAuth.startRunRefreshers = (_s, _r, _p, _ids, signal) =>
    new Promise<unknown>((resolve, reject) => {
      const l: Login = {
        signal: signal as AbortSignal,
        settled: false,
        resolve: () => {
          l.settled = true
          resolve([])
        },
        reject: () => {
          l.settled = true
          reject(new Error('persona login endpoint returned 401'))
        },
      }
      logins.push(l)
    })
  const stopCalls: string[] = []
  const realStop = internals.personaAuth.stopRunRefreshers.bind(internals.personaAuth)
  internals.personaAuth.stopRunRefreshers = (id: string) => {
    stopCalls.push(id)
    realStop(id)
  }
  t.after(async () => {
    for (const l of logins) if (!l.settled) l.resolve()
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
  const live = () => logins.filter(l => !l.settled).length
  return { storage, runId, internals, logins, stopCalls, live }
}

test('a persona-auth task outliving its timed-out disposal does not tear down the resumed successor', async t => {
  const { storage, runId, internals, logins, stopCalls, live } = await harness(t)
  internals.ensureRunPersonasAuthenticated(storage.run(runId))
  await waitUntil(() => logins.length === 1)

  // Kill switch: pause + dispose with a short drain cap; task A's login ignores abort and outlives the drain.
  storage.updateRun(runId, { status: 'paused' })
  await internals.disposeRun(runId, { timeoutMs: 50, reason: 'kill switch tripped' })
  assert.equal(internals.timedOutActors.has(runId), true, 'task A lingers past the drain cap')
  assert.equal(
    internals.runAuthInFlight.has(runId),
    false,
    'disposal cleared the persona-auth slot',
  )

  // Operator resume: the wake's persona-auth gate starts successor task B.
  storage.updateRun(runId, { status: 'running' })
  internals.ensureRunPersonasAuthenticated(storage.run(runId))
  await waitUntil(() => logins.length === 2)
  const successor = internals.runAuthInFlight.get(runId)
  assert.ok(successor, 'successor B holds the persona-auth slot')

  // Task A's login finally rejects.
  const stopsBefore = stopCalls.length
  logins[0]!.reject()
  for (let i = 0; i < 10; i++) await settle()
  await new Promise(resolve => setTimeout(resolve, 50))

  // The wake A's finally schedules re-enters the persona-auth gate (needsLoginPersonaAuth stays true while B is live).
  internals.ensureRunPersonasAuthenticated(storage.run(runId))
  await settle()

  const observed = `started=${logins.length} live=${live()} staleStops=${stopCalls.length - stopsBefore}`
  assert.equal(
    internals.runAuthInFlight.get(runId) === successor,
    true,
    `the settled predecessor must not evict the live successor's persona-auth slot (${observed})`,
  )
  assert.equal(
    stopCalls.length - stopsBefore,
    0,
    `the settled predecessor must not stop the run-keyed refreshers the successor owns (${observed})`,
  )
  assert.equal(successor.signal.aborted, false, 'the successor login keeps running')
  assert.equal(
    logins.length,
    2,
    `no concurrent persona-auth task C starts beside live B (${observed})`,
  )
  assert.equal(live(), 1, `exactly one live persona login drives the run (${observed})`)
})

test('clean twin: a persona-auth task that settles while it owns the slot frees it and records the key', async t => {
  const { storage, runId, internals, logins, stopCalls, live } = await harness(t)
  internals.ensureRunPersonasAuthenticated(storage.run(runId))
  await waitUntil(() => logins.length === 1)
  internals.ensureRunPersonasAuthenticated(storage.run(runId))
  await settle()
  assert.equal(logins.length, 1, 'the in-flight slot single-flights persona auth')

  logins[0]!.resolve()
  await waitUntil(() => !internals.runAuthInFlight.has(runId))
  assert.equal(live(), 0)
  assert.equal(internals.runAuthStarted.has(runId), true, 'the owner recorded its auth key')
  assert.equal(stopCalls.includes(runId), false, 'a successful owner keeps its refreshers')
})
