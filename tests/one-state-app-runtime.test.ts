/**
 * `AppRuntime` while its state changes: calls that arrive while `dispose()` is waiting, parts built or attached in an
 * unusual order, and startup recovery that overlaps another recovery or the shutdown.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { newRun } from '../src/domain.ts'
import { AppRuntime, Store } from '../src/server/app-runtime.ts'
import type { AppRuntimeOptions } from '../src/server/app-runtime.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { OobRelay } from '../src/server/storage/oob-relay.ts'
import { placeRun } from './helpers/place-run.ts'

const DISPOSED = /AppRuntime has been disposed/
const launchScan = async (): Promise<never> => {
  throw new Error('no scan is started here')
}

function setup(t: test.TestContext, options: AppRuntimeOptions = {}) {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-app-runtime-'))
  const runtime = new AppRuntime({ dataDir, ...options })
  t.after(async () => {
    await runtime.dispose()
    rmSync(dataDir, { recursive: true, force: true })
  })
  return { dataDir, runtime }
}

/** A closed relay refuses to prune. */
function isOpen(relay: OobRelay): boolean {
  try {
    relay.pruneNow()
    return true
  } catch (error) {
    assert.match(String(error), /closed/i)
    return false
  }
}

function addRunningRun(store: Store): void {
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'Crashed scan',
    seeds: ['https://app-a.example'],
    environment: 'public',
  })
  const { id } = store.createRun(
    newRun.parse({ requestId: randomUUID(), projectId, goal: 'Crashed scan', capabilityTier: 1 }),
  )
  placeRun(store, id, { status: 'running' })
}

/** A lab recovery that ends when the test says so. */
function heldLab() {
  const calls: PromiseWithResolvers<[]>[] = []
  const recoverOnStartup = (): Promise<[]> => {
    const call = Promise.withResolvers<[]>()
    calls.push(call)
    return call.promise
  }
  return { calls, labRunner: { recoverOnStartup } }
}

test('until dispose() has finished the runtime still answers, and afterwards it refuses', async t => {
  const { runtime } = setup(t)
  const store = runtime.store
  const gate = Promise.withResolvers<void>()
  runtime.registerDisposer('held', () => gate.promise)
  const first = runtime.dispose()
  const second = runtime.dispose()

  assert.equal(runtime.isDisposed, false)
  assert.equal(runtime.store, store)
  assert.equal(runtime.maintenance.isRunning(), true)
  const lateRun = runtime.createRunContext('run-late')
  gate.resolve()

  const report = await first
  assert.deepEqual(report.errors, [])
  assert.deepEqual(
    [report.runsDisposed, report.maintenanceStopped, report.storeClosed, report.alreadyDisposed],
    [1, true, true, false],
  )
  assert.equal(lateRun.signal.aborted, true)
  assert.deepEqual(await second, { ...report, alreadyDisposed: true })
  assert.deepEqual(await runtime.dispose(), { ...report, alreadyDisposed: true })

  assert.equal(runtime.isDisposed, true)
  assert.deepEqual([runtime.hasStore(), runtime.hasMaintenance()], [false, false])
  assert.equal(runtime.stopMaintenance(), false)
  assert.deepEqual(await runtime.reapStartupLabContainers(), [])
  const refused = [
    () => runtime.store,
    () => runtime.maintenance,
    () => runtime.startMaintenance(),
    () => runtime.oob,
    () => runtime.canaryBroker,
    () => runtime.attachStore(store),
    () => runtime.startProjectScheduler(launchScan),
    () => runtime.startupRecover(),
    () => runtime.createRunContext('run-refused'),
  ]
  for (const call of refused) assert.throws(call, DISPOSED)
})

test('a Store first asked for while closing is built and closed', async t => {
  const { runtime } = setup(t)
  runtime.registerDisposer('reads-store', () => void runtime.store)
  const report = await runtime.dispose()
  assert.deepEqual([report.maintenanceStopped, report.storeClosed], [true, true])
  assert.equal(runtime.hasStore(), false)
})

test('a disposer registered while closing never runs, one registered afterwards runs at once', async t => {
  const { runtime } = setup(t)
  const ran: string[] = []
  runtime.registerDisposer('first', () => {
    ran.push('first')
    runtime.registerDisposer('late', () => void ran.push('late'))
  })
  await runtime.dispose()
  assert.deepEqual(ran, ['first'])
  runtime.registerDisposer('after', () => void ran.push('after'))
  assert.deepEqual(ran, ['first', 'after'])
})

test('dispose() called by an abort listener of a run starts a second shutdown', async t => {
  const { runtime } = setup(t)
  assert.ok(runtime.store)
  const run = runtime.createRunContext('run-reentrant')
  const inner: ReturnType<AppRuntime['dispose']>[] = []
  run.signal.addEventListener('abort', () => inner.push(runtime.dispose()))
  const outer = await runtime.dispose()
  assert.equal(inner.length, 1)
  const reports = [outer, await inner[0]!]
  assert.deepEqual(
    reports.map(r => r.alreadyDisposed),
    [false, false],
  )
  assert.equal(reports.filter(r => r.storeClosed).length, 1)
  assert.equal(reports.filter(r => r.maintenanceStopped).length, 1)
  assert.equal(runtime.isDisposed, true)
  assert.deepEqual(await runtime.dispose(), { ...outer, alreadyDisposed: true })
})

test('a relay built while the broker is closing is left open by dispose()', async t => {
  const { runtime } = setup(t)
  const broker = runtime.canaryBroker
  await broker.startImdsListener()
  const closing = runtime.dispose()
  while (runtime.hasCanaryBroker()) await Promise.resolve()
  assert.deepEqual([runtime.isDisposed, runtime.hasOobRelay()], [false, false])
  const relay = runtime.oob
  t.after(() => relay.close())
  assert.equal((await closing).oobClosed, true)
  assert.notEqual(relay, broker.oob)
  await runtime.dispose()
  assert.deepEqual([isOpen(broker.oob), isOpen(relay)], [false, true])
  assert.deepEqual([runtime.isDisposed, runtime.hasOobRelay()], [true, true])
  assert.equal(runtime.hasCanaryBroker(), false)
})

test('a scheduler that was started first is returned again while closing', async t => {
  const { runtime } = setup(t)
  const scheduler = runtime.startProjectScheduler(launchScan)
  assert.equal(runtime.startProjectScheduler(launchScan), scheduler)
  let whileClosing: unknown
  runtime.registerDisposer('asks', () => {
    whileClosing = runtime.startProjectScheduler(launchScan)
  })
  await runtime.dispose()
  assert.equal(whileClosing, scheduler)
  await assert.rejects(scheduler.runNow('any'), /are paused/)
})

test('a scheduler first started while closing is not stopped by dispose()', async t => {
  const { runtime } = setup(t)
  const started: ReturnType<AppRuntime['startProjectScheduler']>[] = []
  runtime.registerDisposer('starts', () => {
    started.push(runtime.startProjectScheduler(launchScan))
  })
  await runtime.dispose()
  const [scheduler] = started
  assert.ok(scheduler)
  // A stopped scheduler says that it is paused; this one still asks the closed runtime for its license.
  await assert.rejects(scheduler.runNow('any'), DISPOSED)
  await scheduler.stop()
  await assert.rejects(scheduler.runNow('any'), /are paused/)
})

test('asking for maintenance before the Store makes two controllers, and dispose() stops the second', async t => {
  t.mock.timers.enable({ apis: ['setInterval'] })
  let passes = 0
  const { runtime } = setup(t, {
    maintenance: {
      ttlRetention: { kind: 'disabled' },
      walCheckpointIntervalMs: 0,
      maintenanceIntervalMs: 100,
      now: () => {
        passes += 1
        return Date.now()
      },
    },
  })
  const passesIn100Ms = (): number => {
    passes = 0
    t.mock.timers.tick(100)
    return passes
  }
  const returned = runtime.maintenance
  assert.equal(returned.isRunning(), false)
  assert.equal(passesIn100Ms(), 1)
  assert.equal(runtime.startMaintenance(), returned)
  assert.equal(passesIn100Ms(), 2)
  await runtime.dispose()
  assert.equal(returned.isRunning(), false)
  assert.ok(passesIn100Ms() > 0)
})

test('a shared Store closed by someone else is replaced together with its maintenance', async t => {
  const { runtime } = setup(t, { useSharedStoreRegistry: true })
  const store = runtime.store
  const maintenance = runtime.maintenance
  assert.equal(maintenance.isRunning(), true)
  store.close()
  assert.equal(runtime.maintenance, maintenance)
  const next = runtime.store
  assert.notEqual(next, store)
  assert.equal(maintenance.isRunning(), false)
  assert.notEqual(runtime.maintenance, maintenance)
  assert.equal(runtime.maintenance.isRunning(), true)
  assert.equal(runtime.store, next)
})

test('attachStore() counts only before the first Store', async t => {
  const { runtime, dataDir } = setup(t, { autoStartMaintenance: false })
  const attached = new Store(join(dataDir, 'a'))
  const ignored = new Store(join(dataDir, 'b'))
  t.after(() => ignored.close())
  runtime.attachStore(attached)
  runtime.attachStore(ignored)
  assert.equal(runtime.store, attached)
  assert.equal(runtime.hasMaintenance(), false)
  assert.equal(runtime.startMaintenance()?.isRunning(), true)
  assert.equal(runtime.hasMaintenance(), true)
})

test('relay and broker are one pair whichever is built first', t => {
  const relayFirst = setup(t).runtime
  const relay = relayFirst.oob
  assert.equal(relayFirst.hasCanaryBroker(), false)
  assert.equal(relayFirst.canaryBroker.oob, relay)
  assert.equal(relayFirst.oob, relay)

  const brokerFirst = setup(t).runtime
  const broker = brokerFirst.canaryBroker
  assert.equal(brokerFirst.hasOobRelay(), true)
  assert.equal(brokerFirst.oob, broker.oob)
  assert.equal(brokerFirst.canaryBroker, broker)
})

test('a broker attached after a relay replaces it, and the relay stays open', async t => {
  const { runtime, dataDir } = setup(t)
  const relay = runtime.oob
  t.after(() => relay.close())
  const broker = new CanaryBroker({ oobDirectory: join(dataDir, 'b') })
  runtime.attachCanaryBroker(broker)
  assert.equal(runtime.oob, broker.oob)
  await runtime.dispose()
  assert.deepEqual([isOpen(relay), isOpen(broker.oob)], [true, false])
})

for (const how of ['attached after the broker', 'given beside the broker'] as const)
  test(`a different relay ${how} is returned by oob, and dispose() closes only the broker's own`, async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-app-runtime-oob-'))
    const broker = new CanaryBroker({ oobDirectory: join(dir, 'a') })
    const relay = new OobRelay({ directory: join(dir, 'b') })
    t.after(() => {
      relay.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const given = how === 'given beside the broker'
    const { runtime } = setup(t, given ? { canaryBroker: broker, oobRelay: relay } : {})
    if (!given) {
      runtime.attachCanaryBroker(broker)
      runtime.attachOobRelay(relay)
    }
    assert.equal(runtime.canaryBroker, broker)
    assert.equal(runtime.oob, relay)
    const binding = { token: `kovo-canary-${'a'.repeat(32)}`, canaryId: 'c', runId: 'run-split' }
    for (const side of [broker.oob, relay]) side.registerCanary(binding)
    await runtime.createRunContext('run-split').dispose()
    assert.deepEqual([broker.oob.status().bindings, relay.status().bindings], [0, 1])
    await runtime.dispose()
    assert.deepEqual([isOpen(broker.oob), isOpen(relay)], [false, true])
  })

test('recovery calls share one pass, and a forced one replaces it for later callers', async t => {
  const { runtime } = setup(t)
  const { calls, labRunner } = heldLab()
  const first = runtime.startupRecover({ labRunner })
  const joined = runtime.startupRecover({ labRunner })
  assert.equal(calls.length, 1)
  const forced = runtime.startupRecover({ labRunner, force: true })
  assert.equal(calls.length, 2)
  const joinedForced = runtime.startupRecover({ labRunner })
  let settled = false
  void joinedForced.then(() => {
    settled = true
  })
  calls[0]!.resolve([])
  assert.equal((await first).alreadyRecovered, false)
  assert.equal((await joined).alreadyRecovered, true)
  assert.equal(settled, false)
  calls[1]!.resolve([])
  assert.equal((await forced).alreadyRecovered, false)
  assert.equal((await joinedForced).alreadyRecovered, true)
  assert.equal(calls.length, 2)
})

test('a failed lab clean-up is named in the report, which later callers get until a recovery is forced', async t => {
  const { runtime } = setup(t)
  const { calls, labRunner } = heldLab()
  const first = runtime.startupRecover({ labRunner })
  const down = new Error('lab is down')
  calls[0]!.reject(down)
  const failed = { ok: false, error: { kind: 'lab_reap_failed', cause: down } }
  assert.deepEqual((await first).labResults, failed)
  assert.deepEqual((await runtime.startupRecover({ labRunner })).labResults, failed)
  assert.equal(calls.length, 1)
  const forced = runtime.startupRecover({ labRunner, force: true })
  calls[1]!.resolve([])
  assert.deepEqual((await forced).labResults, { ok: true, value: [] })
  assert.equal((await forced).alreadyRecovered, false)
  assert.equal((await runtime.startupRecover({ labRunner })).alreadyRecovered, true)
})

test('a store that cannot be recovered rejects, reaches no lab, and is tried again by the next caller', async t => {
  const { runtime } = setup(t, { autoRecoverStore: false })
  const { calls, labRunner } = heldLab()
  const { client } = runtime.store
  addRunningRun(runtime.store)
  client.exec(
    "CREATE TRIGGER full BEFORE UPDATE OF status ON runs BEGIN SELECT RAISE(ABORT, 'disk is full'); END",
  )
  await assert.rejects(runtime.startupRecover({ labRunner }), /disk is full/)
  assert.equal(calls.length, 0)
  client.exec('DROP TRIGGER full')
  const second = runtime.startupRecover({ labRunner })
  calls[0]!.resolve([])
  const report = await second
  assert.deepEqual([report.storeReport.pausedRuns, report.alreadyRecovered], [1, false])
})

test('dispose() does not wait for a recovery, which still ends for its callers', async t => {
  const { runtime } = setup(t)
  const { calls, labRunner } = heldLab()
  const first = runtime.startupRecover({ labRunner })
  const joined = runtime.startupRecover({ labRunner })
  const report = await runtime.dispose()
  assert.equal(report.storeClosed, true)
  calls[0]!.resolve([])
  assert.equal((await first).alreadyRecovered, false)
  assert.equal((await joined).alreadyRecovered, true)
  assert.throws(() => runtime.startupRecover({ labRunner }), DISPOSED)
})
