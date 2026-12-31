/**
 * Start and stop of `StorageMaintenanceController`, in every order that changes what its two timers do.
 * Each tick is seen through the options the controller calls: a WAL tick asks once for the active runs, a full pass reads
 * the clock and asks twice.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { StorageMaintenanceController } from '../src/server/storage/storage-maintenance.ts'
import { Store } from '../src/server/store.ts'

const WAL_TICK = ['runs']
const FULL_PASS = ['clock', 'runs', 'runs']

function upkeep(
  t: test.TestContext,
  walCheckpointIntervalMs: number,
  maintenanceIntervalMs: number,
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-upkeep-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  t.mock.timers.enable({ apis: ['setInterval'] })
  const calls: string[] = []
  const errors: unknown[] = []
  let onTick = (): void => {}
  const controller = new StorageMaintenanceController({
    store,
    ttlRetention: { kind: 'disabled' },
    walCheckpointIntervalMs,
    maintenanceIntervalMs,
    now: () => {
      calls.push('clock')
      return Date.now()
    },
    getActiveRunIds: () => {
      calls.push('runs')
      onTick()
      return []
    },
    onError: (stage, error) => errors.push([stage, error]),
  })
  t.after(() => {
    controller.stop()
    assert.deepEqual(errors, [])
  })
  return {
    controller,
    /** Move the clock and return what the timers did. */
    pass: (ms: number): string[] => {
      calls.length = 0
      t.mock.timers.tick(ms)
      return [...calls]
    },
    duringTick: (action: () => void): void => {
      onTick = action
    },
  }
}

test('a new controller does nothing until it is started', t => {
  const { controller, pass } = upkeep(t, 100, 250)
  assert.equal(controller.isRunning(), false)
  assert.deepEqual(pass(1000), [])
})

test('a second start keeps the running timers and their due times', t => {
  const { controller, pass } = upkeep(t, 100, 250)
  controller.start()
  assert.deepEqual(pass(60), [])
  controller.start()
  assert.equal(controller.isRunning(), true)
  assert.deepEqual(pass(40), WAL_TICK)
  assert.deepEqual(pass(100), WAL_TICK)
  assert.deepEqual(pass(50), FULL_PASS)
})

test('stop before start does not prevent a later start', t => {
  const { controller, pass } = upkeep(t, 100, 250)
  controller.stop()
  assert.equal(controller.isRunning(), false)
  assert.deepEqual(pass(1000), [])
  controller.start()
  assert.equal(controller.isRunning(), true)
  assert.deepEqual(pass(100), WAL_TICK)
})

test('stop ends both timers, a second stop is harmless, and a restart counts from zero', t => {
  const { controller, pass } = upkeep(t, 100, 250)
  controller.start()
  assert.deepEqual(pass(60), [])
  controller.stop()
  controller.stop()
  assert.equal(controller.isRunning(), false)
  assert.deepEqual(pass(1000), [])
  controller.start()
  assert.deepEqual(pass(99), [])
  assert.deepEqual(pass(1), WAL_TICK)
  assert.deepEqual(pass(100), WAL_TICK)
  assert.deepEqual(pass(50), FULL_PASS)
})

test('stop during a WAL tick cancels a full pass due at the same moment', t => {
  const { controller, pass, duringTick } = upkeep(t, 100, 100)
  duringTick(() => controller.stop())
  controller.start()
  assert.deepEqual(pass(100), WAL_TICK)
  assert.equal(controller.isRunning(), false)
  assert.deepEqual(pass(1000), [])
})

test('stop during a full pass lets that pass finish and starts no other', t => {
  const { controller, pass, duringTick } = upkeep(t, 0, 100)
  duringTick(() => controller.stop())
  controller.start()
  assert.deepEqual(pass(100), FULL_PASS)
  assert.equal(controller.isRunning(), false)
  assert.deepEqual(pass(1000), [])
})

test('stop and start during a tick leave one fresh set of timers', t => {
  const { controller, pass, duringTick } = upkeep(t, 100, 0)
  duringTick(() => {
    controller.stop()
    controller.start()
  })
  controller.start()
  assert.deepEqual(pass(100), WAL_TICK)
  assert.equal(controller.isRunning(), true)
  assert.deepEqual(pass(99), [])
  assert.deepEqual(pass(1), WAL_TICK)
})

for (const { title, wal, full, running, seen } of [
  { title: 'only the WAL timer', wal: 100, full: 0, running: true, seen: WAL_TICK },
  { title: 'only the full-pass timer', wal: -1, full: 100, running: true, seen: FULL_PASS },
  { title: 'no timer', wal: 0, full: 0, running: false, seen: [] },
]) {
  test(`${title} enabled: start, stop and start again`, t => {
    const { controller, pass } = upkeep(t, wal, full)
    controller.start()
    assert.equal(controller.isRunning(), running)
    assert.deepEqual(pass(100), seen)
    controller.stop()
    assert.equal(controller.isRunning(), false)
    assert.deepEqual(pass(1000), [])
    controller.start()
    assert.equal(controller.isRunning(), running)
    assert.deepEqual(pass(100), seen)
  })
}
