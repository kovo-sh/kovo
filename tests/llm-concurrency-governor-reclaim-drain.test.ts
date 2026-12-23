/**
 * F3b: a stale-permit reclaim must wake already-queued acquirers (FIFO) instead of stranding them until an
 * unrelated release. Pure in-process with an injected clock (no I/O, no timers), well under 5s.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { LLM_CONCURRENCY_GOVERNOR_BOUNDS } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createLlmConcurrencyGovernor } from '../src/server/runtime/llm/llm-concurrency-governor.ts'

const runtimeAt = (monotonicNow: () => number) => ({ ...liveHostRuntime, monotonicNow })
const flush = (): Promise<void> => new Promise(resolve => setImmediate(resolve))

const singleSlot = (clock: { t: number }) =>
  createLlmConcurrencyGovernor({
    initialLimit: 1,
    minLimit: 1,
    maxLimit: 1,
    runtime: runtimeAt(() => clock.t),
  })

test('reclaiming a stale permit on acquire wakes the queued FIFO head immediately', async () => {
  const clock = { t: 0 }
  const gov = singleSlot(clock)
  await gov.acquire() // abandoned: never released
  let headGranted = false
  const head = gov.acquire().then(r => ((headGranted = true), r))
  await flush()
  assert.equal(headGranted, false, 'slot is held and not yet stale')
  assert.equal(gov.snapshot().queued, 1)

  clock.t += LLM_CONCURRENCY_GOVERNOR_BOUNDS.permitMaxHoldMs + 1
  let tailGranted = false
  const tail = gov.acquire().then(r => ((tailGranted = true), r))
  await flush()
  assert.equal(headGranted, true, 'reclaimed slot goes to the queued head, not stranded')
  assert.equal(tailGranted, false, 'FIFO: the later caller still waits behind the head')
  assert.deepEqual(
    [gov.snapshot().reclaimed, gov.snapshot().inFlight, gov.snapshot().queued],
    [1, 1, 1],
  )

  ;(await head)()
  const releaseTail = await tail
  assert.equal(tailGranted, true)
  releaseTail()
  assert.deepEqual([gov.snapshot().inFlight, gov.snapshot().queued], [0, 0])
})

test('after a release fills the freed slot, the next acquire reclaims the stale permit and wakes the remaining waiter', async () => {
  const clock = { t: 0 }
  const gov = createLlmConcurrencyGovernor({
    initialLimit: 2,
    minLimit: 1,
    maxLimit: 2,
    runtime: runtimeAt(() => clock.t),
  })
  await gov.acquire() // abandoned
  const live = await gov.acquire()
  const granted: string[] = []
  const a = gov.acquire().then(r => (granted.push('a'), r))
  const c = gov.acquire().then(r => (granted.push('c'), r))
  await flush()
  assert.deepEqual(granted, [])

  clock.t += LLM_CONCURRENCY_GOVERNOR_BOUNDS.permitMaxHoldMs + 1
  live() // frees one slot below capacity: no reclaim needed, the head takes it
  await flush()
  assert.deepEqual(granted, ['a'], 'one release grants the head into the freed slot')
  // The next acquire reclaims the abandoned permit and wakes the remaining queued waiter first.
  let lateGranted = false
  const late = gov.acquire().then(r => ((lateGranted = true), r))
  await flush()
  assert.deepEqual(granted, ['a', 'c'])
  assert.equal(lateGranted, false)
  assert.equal(gov.snapshot().reclaimed, 1)
  ;(await a)()
  ;(await late)()
  ;(await c)()
  assert.deepEqual([gov.snapshot().inFlight, gov.snapshot().queued], [0, 0])
})
