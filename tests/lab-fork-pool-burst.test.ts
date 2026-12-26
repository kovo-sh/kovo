/**
 * Bursts of concurrent checkouts on the one launch queue (`lab-fork-launch-queue.ts`), over the REAL `LabForkPool`:
 * every checkout is served, boots stay within the host's CPUs and memory, and nobody waits on a fork that only idles.
 */
import assert from 'node:assert/strict'
import { channel } from 'node:diagnostics_channel'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { LabForkUniverse } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { forkOf, GIB, POOL_RUN, scriptedForkPool, settle } from './helpers/lab-fork-pool-harness.ts'

/** Messages published on `name` while the test runs. */
function counted(t: TestContext, name: string): () => number {
  let seen = 0
  const onMessage = (): void => void (seen += 1)
  channel(name).subscribe(onMessage)
  t.after(() => void channel(name).unsubscribe(onMessage))
  return () => seen
}

for (const burst of [4, 8, 16])
  for (const hostCpus of [1, 4])
    test(`${burst} checkouts at once on ${hostCpus} CPU(s): all served, no memory overrun, no refusal`, async t => {
      const stockHits = counted(t, 'lab.fork.stock_hit')
      const charged = counted(t, 'lab.fork.inflight_charged')
      const h = scriptedForkPool(t, { hostCpus, hostBytes: (burst + 2) * GIB })
      await h.prewarm(10)
      const checkouts = Array.from({ length: burst }, () => h.fork())
      await h.bootAll()
      const forks = (await Promise.all(checkouts)).map(forkOf)
      assert.equal(new Set(forks.map(f => f.forkId)).size, burst)
      assert.equal(h.sim.peakBoots <= hostCpus && h.sim.peakBoots >= 1, true)
      assert.ok(h.sim.leastFreeBytes >= 0, `${h.sim.leastFreeBytes} bytes left at the peak`)
      assert.ok(h.running.size > burst, 'the stock is kept after the burst')
      assert.ok(stockHits() >= 1 && charged() === h.launched())
      // Nothing latched: the next round is served too.
      await Promise.all(forks.map(f => f.dispose()))
      const next = h.fork()
      await h.bootAll()
      forkOf(await next)
    })

test('a finished boot goes to the oldest checkout, whichever boot it was', async t => {
  const h = scriptedForkPool(t)
  const [first, second] = [h.fork(), h.fork()]
  await settle()
  await h.boot(2, 1)
  assert.equal(forkOf(await first).forkId, 'f2')
  await h.boot(1, 1)
  assert.equal(forkOf(await second).forkId, 'f1')
})

test('an aborted checkout leaves its boot in an armed stock, and cancels it in an unarmed run', async t => {
  const armed = scriptedForkPool(t)
  await armed.prewarm(1)
  forkOf(await armed.fork())
  const caller = new AbortController()
  const left = armed.fork(caller.signal)
  await settle()
  caller.abort(new Error('caller left'))
  await assert.rejects(left, /caller left/)
  await armed.bootAll()
  assert.deepEqual(armed.cancelled, [])
  const launched = armed.launched()
  forkOf(await armed.fork())
  assert.ok(armed.launched() >= launched)

  const unarmed = scriptedForkPool(t)
  const gone = new AbortController()
  const alone = unarmed.fork(gone.signal)
  await settle()
  gone.abort(new Error('caller left'))
  await assert.rejects(alone, /caller left/)
  await settle()
  assert.deepEqual([unarmed.cancelled, unarmed.booting.size], [['f1'], 0])
})

/** `count` forks checked out one after the other in an unarmed run. */
async function holding(
  h: ReturnType<typeof scriptedForkPool>,
  count: number,
): Promise<LabForkUniverse[]> {
  const held: LabForkUniverse[] = []
  for (let i = 0; i < count; i++) {
    const checkout = h.fork()
    await h.bootAll()
    held.push(forkOf(await checkout))
  }
  return held
}

test('idle explore forks make room for waiting checkouts: no deadlock, no memory overrun', async t => {
  const reclaimed = counted(t, 'lab.fork.idle_reclaimed')
  const h = scriptedForkPool(t, { hostBytes: 4 * GIB })
  const idle = new Set<LabForkUniverse>()
  for (const fork of await holding(h, 4)) {
    idle.add(fork)
    fork.markReclaimable(() => idle.delete(fork))
  }
  const checkouts = Array.from({ length: 4 }, () => h.fork())
  await h.bootAll()
  for (const outcome of await Promise.all(checkouts)) forkOf(outcome)
  assert.deepEqual([idle.size, reclaimed(), h.running.size], [0, 4, 4])
  assert.equal(h.sim.leastFreeBytes, 0)
})

test('a fork back in use is never reclaimed, whether its offer was taken back or refused', async t => {
  const h = scriptedForkPool(t, { hostBytes: 2 * GIB })
  const [resumed, busy] = await holding(h, 2)
  resumed!.markReclaimable(() => assert.fail('the offer was taken back'))()
  let asked = 0
  busy!.markReclaimable(() => (asked++, false))
  const checkout = h.fork()
  await settle()
  assert.equal(asked, 1)
  assert.equal(h.booting.size, 1, 'nothing left to wait for: it boots alone')
  await h.bootAll()
  forkOf(await checkout)
  assert.ok(!resumed!.lifetime.signal.aborted && !busy!.lifetime.signal.aborted)
})

test('a fork being reaped is not charged: its memory is already back', async t => {
  const h = scriptedForkPool(t, { hostBytes: GIB })
  const [held] = await holding(h, 1)
  const gate = Promise.withResolvers<void>()
  h.sim.reapGate = gate.promise
  const disposed = held!.dispose()
  const next = h.fork()
  await settle()
  assert.equal(h.booting.size, 1, 'boots beside the teardown')
  await h.bootAll()
  forkOf(await next)
  gate.resolve()
  await disposed
})

test('a measured fork set lets the boots start that its estimate held back', async t => {
  const h = scriptedForkPool(t, { forkBytes: 4 * GIB, hostBytes: 4 * GIB })
  const checkouts = [h.fork(), h.fork(), h.fork()]
  await settle()
  assert.equal(h.booting.size, 1)
  h.sim.forkBytes = GIB
  h.pool.pump()
  assert.equal(h.booting.size, 3)
  await h.bootAll()
  for (const outcome of await Promise.all(checkouts)) forkOf(outcome)
  await h.pool.disposeRun(POOL_RUN)
  assert.equal(h.running.size, 0)
})
