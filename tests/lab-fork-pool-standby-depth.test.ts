/**
 * Fork stock of the lab fork pool: how `resolveLabForkStandbyDepth` sizes it, and how the REAL `LabForkPool` keeps it
 * through claims, failures, template swaps and teardown (`helpers/lab-fork-pool-harness.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  LAB_FORK_STANDBY_HOST_MEMORY_SHARE,
  resolveLabForkConcurrentBoots,
  resolveLabForkStandbyDepth,
} from '../src/server/run-safety-budgets.ts'
import type { LabForkStandbyLoad } from '../src/server/run-safety-budgets.ts'
import { forkOf, GIB, POOL_RUN, scriptedForkPool, settle } from './helpers/lab-fork-pool-harness.ts'

const BOOT_MS = 30_000

const sized = (load: Partial<LabForkStandbyLoad>) =>
  resolveLabForkStandbyDepth({
    ...{ armed: true, waiting: 0, activeNonIdle: 0, arrivalsInFastestBootWindow: 0 },
    ...{ stocked: 0, launching: 0, forkMemoryBytes: GIB, hostAvailableBytes: 64 * GIB },
    ...{ hostCpus: 8, forkCpus: 1 },
    ...load,
  })

test('stock: waiting + in use + arrivals within one fastest boot, at least one while armed', () => {
  assert.equal(sized({}).depth, 1)
  assert.equal(sized({ waiting: 2, activeNonIdle: 3, arrivalsInFastestBootWindow: 4 }).depth, 9)
  const unarmed = sized({ armed: false, waiting: 5, activeNonIdle: 2 })
  assert.deepEqual([unarmed.depth, unarmed.wanted], [0, 0])
})

test('stock: host memory is the only ceiling, and an unusable reading keeps the one armed standby', () => {
  const hostAvailableBytes = 16 * GIB
  const poolBytes = hostAvailableBytes * LAB_FORK_STANDBY_HOST_MEMORY_SHARE
  for (const forkMemoryBytes of [GIB / 4, GIB, 3 * GIB]) {
    const fitting = Math.floor(poolBytes / forkMemoryBytes)
    let previous = 0
    for (let waiting = 0; waiting <= 2 * fitting; waiting++) {
      const { depth } = sized({ waiting, forkMemoryBytes, hostAvailableBytes })
      assert.ok(depth >= previous && depth * forkMemoryBytes <= poolBytes, `at demand ${waiting}`)
      previous = depth
    }
    assert.equal(previous, fitting, 'demand past the ceiling fills it exactly')
  }
  for (const forkMemoryBytes of [2 * poolBytes, 0, NaN])
    assert.equal(sized({ waiting: 9, forkMemoryBytes, hostAvailableBytes }).depth, 1)
  for (const unread of [0, NaN]) {
    const { depth, bootFits } = sized({ waiting: 9, hostAvailableBytes: unread })
    assert.deepEqual([depth, bootFits], [1, false])
  }
})

test('a boot fits only beside the memory of every boot in flight', () => {
  const host = { hostAvailableBytes: 4 * GIB }
  assert.equal(sized({ ...host, launching: 3 }).bootFits, true)
  assert.equal(sized({ ...host, launching: 4 }).bootFits, false)
  assert.equal(sized({ ...host, launching: 9 }).poolBytes, 0, 'never below nothing')
})

test('CPU pacing: a boot counts for two cores at most, and a small host still boots one', () => {
  assert.equal(resolveLabForkConcurrentBoots(2, 4), 1)
  assert.equal(resolveLabForkConcurrentBoots(1, 2), 1)
  assert.equal(resolveLabForkConcurrentBoots(4, 4), 2)
  assert.equal(resolveLabForkConcurrentBoots(16, 1), 16)
  for (const unread of [0, NaN]) assert.equal(resolveLabForkConcurrentBoots(8, unread), 4)
  assert.equal(resolveLabForkConcurrentBoots(NaN, 1), 1)
})

test('checkouts within one boot deepen the stock, and older ones no longer count', async t => {
  const h = scriptedForkPool(t)
  await h.prewarm(BOOT_MS)
  await forkOf(await h.fork()).dispose()
  assert.equal(h.booting.size, 2, 'one in use and one arrival')
  const second = h.fork()
  await settle()
  assert.equal(h.booting.size, 3, 'one waiting and two arrivals')
  h.sim.clock += BOOT_MS
  await h.boot(2, 0)
  await forkOf(await second).dispose()
  assert.equal(h.launched(), 4, 'two boots left for a run that wants one')
  await h.boot(3, BOOT_MS)
  forkOf(await h.fork())
  assert.equal(h.launched(), 5, 'one in use and one arrival again')
})

test('a template swap ends the stock of the old template: booted and booting', async t => {
  const h = scriptedForkPool(t)
  await h.prewarm(BOOT_MS)
  const held = forkOf(await h.fork())
  assert.ok(h.booting.size > 1)
  await h.boot(2, 0)
  const stale = [...h.booting].map(at => `f${at}`)
  h.sim.template = 'template-b'
  const swapped = h.fork()
  await settle()
  assert.deepEqual([...h.running], [held.forkId], 'the stale booted fork is disposed')
  assert.deepEqual(h.cancelled, stale, 'the stale boots are cancelled')
  await h.bootAll()
  assert.ok(Number(forkOf(await swapped).forkId.slice(1)) > 1 + stale.length + 1)
})

test('run close and prewarm abort end the whole stock; a checked-out fork outlives only the abort', async t => {
  const h = scriptedForkPool(t)
  const standby = new AbortController()
  await h.prewarm(BOOT_MS, standby.signal)
  const held = forkOf(await h.fork())
  await h.boot(2, 0)
  assert.ok(h.booting.size > 0 && h.running.size === 2)
  standby.abort()
  await settle()
  assert.deepEqual([[...h.running], h.booting.size], [[held.forkId], 0])
  const launched = h.launched()
  await h.pool.disposeRun(POOL_RUN)
  assert.deepEqual([[...h.running], h.droppedWith], [[], [[]]])
  assert.equal(h.launched(), launched, 'neither booted a replacement')
})

test('a failed standby boot never spins: the next checkout or prewarm boots again', async t => {
  const h = scriptedForkPool(t)
  const signal = new AbortController().signal
  const failing = h.pool.prewarm(POOL_RUN, signal)
  await settle()
  const failed = assert.rejects(failing, /standby launch for run run-pool-a failed/)
  await h.fail(1, 'container start failed')
  await failed
  assert.equal(h.launched(), 1)
  const again = h.pool.prewarm(POOL_RUN, signal)
  await h.bootAll()
  assert.deepEqual(await again, { kind: 'ready' })
  assert.equal(forkOf(await h.fork()).forkId, 'f2')
  const launched = h.launched()
  for (const at of h.booting) await h.fail(at, 'container start failed')
  assert.equal(h.launched(), launched, 'no boot after the failures')
  const next = h.fork()
  await h.bootAll()
  forkOf(await next)
})
