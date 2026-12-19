/**
 * Runner-local host test-slot custody (scripts/lib/test-slot-custody.mts over the real pid-claim pool,
 * scripts/run-fast-tests.mjs createTestSlotPool): a run claims host slots O(lanes), not O(files), while the host cap,
 * no-hold-and-wait and cross-runner head-of-line fairness still hold. Hermetic temp slot dirs, < 5s.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test, type TestContext } from 'node:test'

import { createTestSlotCustody, type HostSlotPool } from '../scripts/lib/test-slot-custody.mts'

type RealPool = HostSlotPool & { releaseAll(): void }
const fast = (await import('../scripts/run-fast-tests.mjs' as string)) as {
  createTestSlotPool(o: {
    dir: string
    slots: number
    pid?: number
    isAlive?: (pid: number) => boolean
  }): RealPool
}

// Removed once every test's runners released their slots (per-test `after` hooks run before this file-level one).
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
function slotDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-slot-custody-'))
  roots.push(dir)
  return join(dir, 'test-slots')
}

/** Two runners (distinct pids) sharing one host slot dir; both pids count as alive. */
function runner(t: TestContext, dir: string, slots: number, pid: number) {
  const pool = fast.createTestSlotPool({ dir, slots, pid, isAlive: () => true })
  const custody = createTestSlotCustody(pool)
  t.after(() => {
    custody.releaseParked()
    pool.releaseAll()
  })
  return { pool, custody }
}

const slotFiles = (dir: string): number => readdirSync(dir).filter(n => /^slot-\d+$/.test(n)).length
const tick = () => new Promise(res => setTimeout(res, 5))

test('1,352 files over 4 lanes claim host slots once per lane, never once per file', async t => {
  const dir = slotDir()
  const { pool, custody } = runner(t, dir, 4, 900_001)
  const files = Array.from({ length: 1352 }, (_, i) => i)
  let inflight = 0
  let peak = 0
  const lane = async (mine: number[]) => {
    for (const _ of mine) {
      const lease = await custody.acquire(1)
      inflight += 1
      peak = Math.max(peak, inflight)
      assert.ok(slotFiles(dir) <= 4, 'host cap exceeded')
      await Promise.resolve()
      inflight -= 1
      lease.release()
    }
  }
  await Promise.all([0, 1, 2, 3].map(l => lane(files.filter(f => f % 4 === l))))
  const s = custody.stats()
  assert.equal(s.acquisitions, 1352)
  assert.ok(s.hostClaims <= 4, `host claims ${s.hostClaims} must be O(lanes)`)
  assert.equal(pool.stats().acquisitions, s.hostClaims)
  assert.ok(
    peak > 1 && peak <= s.hostClaims,
    `peak ${peak} concurrent units over ${s.hostClaims} claimed slots`,
  )
  // Parked slots stay claimed until the unit pool drains, then go back to the host.
  assert.equal(slotFiles(dir), s.hostClaims)
  assert.equal(custody.releaseParked(), s.hostClaims)
  assert.equal(slotFiles(dir), 0)
})

test('weighted units still hold their full weight inside the host cap', async t => {
  const dir = slotDir()
  const { custody } = runner(t, dir, 3, 900_002)
  const heavy = await custody.acquire(3)
  assert.deepEqual([...heavy.indices].sort(), [0, 1, 2])
  let lightServed = false
  const light = custody.acquire(1).then(l => ((lightServed = true), l))
  await tick()
  assert.equal(lightServed, false, 'a full host cap must make the next unit wait')
  heavy.release()
  const l = await light
  assert.equal(l.weight, 1)
  assert.ok(l.slotWaitMs > 0)
  // An over-cap weight is clamped to the pool, so a heavy unit always fits an idle host.
  l.release()
  assert.equal((await custody.acquire(99)).weight, 3)
})

test('no hold-and-wait: a short custody hands its parked slots back before waiting on the host', async t => {
  const dir = slotDir()
  const a = runner(t, dir, 2, 900_003)
  const b = runner(t, dir, 2, 900_004)
  const aOne = await a.custody.acquire(1)
  const bOne = await b.custody.acquire(1)
  aOne.release() // parked with runner A: still claimed host-wide
  assert.equal(slotFiles(dir), 2)
  let aServed = false
  const aTwo = a.custody.acquire(2).then(l => ((aServed = true), l))
  await tick()
  assert.equal(aServed, false)
  assert.equal(slotFiles(dir), 1, 'A must not hold its parked slot while it waits for two')
  bOne.release()
  const lease = await aTwo
  assert.equal(lease.indices.length, 2)
  assert.equal(slotFiles(dir), 2)
})

test('cross-runner fairness: a release returns to the host while another runner waits at the head', async t => {
  const dir = slotDir()
  const a = runner(t, dir, 1, 900_005)
  const b = runner(t, dir, 1, 900_006)
  const held = await a.custody.acquire(1)
  let bServed = false
  const bLease = b.custody.acquire(1).then(l => ((bServed = true), l))
  await tick() // B found the host full and claimed the host-wide head
  const aNext = a.custody.acquire(1)
  held.release()
  const got = await bLease
  assert.equal(bServed, true, 'the waiting runner, not the releasing one, gets the slot')
  assert.equal(a.custody.stats().acquisitions, 1)
  got.release()
  await aNext
  assert.equal(a.custody.stats().acquisitions, 2)
})
