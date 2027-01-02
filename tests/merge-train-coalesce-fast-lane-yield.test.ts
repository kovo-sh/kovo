/**
 * The coalesce wait holds the consumer flock for up to its window, so a `--fast-lane` that starts waiting
 * mid-window (fast-lane-wait.json beside main-red.lock) must end it on the next poll (`reason=fast_lane_wait`),
 * never sit the window out; drainRollingTrain hands every coalesce the reader for its own red lock.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { coalesceSingleTicket } from '../scripts/lib/merge-train-coalesce.mts'
import {
  clearFastLaneWait,
  fastLaneWaitBeside,
  writeFastLaneWait,
} from '../scripts/lib/merge-train-fast-lane-wait.mts'
import { acquireQueueLock } from '../scripts/lib/merge-train-queue-store.mts'
import { drainRollingTrain, type CoalesceYield } from '../scripts/lib/merge-train-queue.mjs'

function stateDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-coalesce-fast-lane-'))
  t.after(() => {
    clearFastLaneWait(dir)
    rmSync(dir, { recursive: true, force: true })
  })
  return dir
}

test('a fast-lane marker that appears mid-window ends the coalesce wait on the next poll', async t => {
  const dir = stateDir(t)
  const redLock = join(dir, 'main-red.lock')
  const windowMs = 60_000
  const pollMs = 2000
  let clock = 0
  let polls = 0
  const logs: string[] = []
  const r = await coalesceSingleTicket({
    claimable: () => [{ priority: 'normal' }],
    targetBatchSize: () => 4,
    log: m => logs.push(m),
    fastLaneWait: () => fastLaneWaitBeside(redLock),
    windowMs,
    pollMs,
    activeDrum: () => null,
    feeders: () => 2, // siblings keep finishing: without the yield the wait runs the full window
    gatesInFlight: () => 0,
    now: () => clock,
    sleep: async ms => {
      clock += ms
      polls++
      // The fast lane starts waiting during the second poll interval.
      if (polls === 2)
        writeFastLaneWait(dir, { since: 'now', branches: ['agents/x'], holderPid: null })
    },
  })
  assert.equal(r.reason, 'fast_lane_wait')
  assert.equal(polls, 2, 'the wait ends on the poll right after the marker appears')
  assert.equal(r.waitedMs, 2 * pollMs)
  assert.ok(r.waitedMs < windowMs)
  assert.match(
    logs.at(-1)!,
    /^COALESCE_DECISION waited_ms=4000 .*reason=fast_lane_wait .*window_ms=60000$/,
  )
})

test('without a fast lane the same wait runs its full window', async () => {
  let clock = 0
  const r = await coalesceSingleTicket({
    claimable: () => [{ priority: 'normal' }],
    targetBatchSize: () => 4,
    log: () => {},
    fastLaneWait: () => null,
    windowMs: 10_000,
    pollMs: 2000,
    activeDrum: () => null,
    feeders: () => 2,
    gatesInFlight: () => 0,
    now: () => clock,
    sleep: async ms => {
      clock += ms
    },
  })
  assert.equal(r.reason, 'window_elapsed')
  assert.equal(r.waitedMs, 10_000)
})

test('drainRollingTrain hands its coalesce step the fast-lane reader beside its red lock', async t => {
  const dir = stateDir(t)
  const seen: (string | null)[] = []
  const r = await drainRollingTrain({}, {
    file: join(dir, 'queue.json'),
    lockPath: join(dir, 'queue.lock'),
    redLock: join(dir, 'main-red.lock'),
    stopped: () => false,
    codeFreshness: { check: () => ({ stale: false }) },
    coalesce: async (y: CoalesceYield) => {
      seen.push(y.fastLaneWait()?.branches.join(',') ?? null)
      writeFastLaneWait(dir, { since: 'now', branches: ['agents/fast'], holderPid: null })
      seen.push(y.fastLaneWait()?.branches.join(',') ?? null)
      clearFastLaneWait(dir) // this marker is our own pid: drop it so the claim turn runs
      return { waitedMs: 0, queued: 0, feeders: null, targetBatchSize: 4, reason: 'empty' }
    },
    runCycle: async () => ({ code: 0, dequeued: 0 }),
    sweepOrphans: async () => {},
  } as Parameters<typeof drainRollingTrain>[1])
  assert.deepEqual(seen, [null, 'agents/fast'])
  assert.equal(r.status, 'IDLE')
})

test('a fast_lane_wait coalesce decision yields the flock before any head claim (no runCycle)', async t => {
  const dir = stateDir(t)
  const redLock = join(dir, 'main-red.lock')
  const lockPath = join(dir, 'queue.lock')
  let cycles = 0
  const r = await drainRollingTrain({}, {
    file: join(dir, 'queue.json'),
    lockPath,
    redLock,
    stopped: () => false,
    codeFreshness: { check: () => ({ stale: false }) },
    coalesce: (y: CoalesceYield) =>
      coalesceSingleTicket({
        file: join(dir, 'queue.json'),
        claimable: () => [{ priority: 'normal' }],
        targetBatchSize: () => 4,
        log: () => {},
        fastLaneWait: y.fastLaneWait,
        windowMs: 60_000,
        pollMs: 1000,
        activeDrum: () => null,
        feeders: () => 2,
        gatesInFlight: () => 0,
        now: () => 0,
        sleep: async () => {
          writeFastLaneWait(dir, { since: 'now', branches: ['agents/fast'], holderPid: null })
        },
      } as Parameters<typeof coalesceSingleTicket>[0]),
    runCycle: async () => {
      cycles++
      return { code: 0, dequeued: 1 }
    },
    sweepOrphans: async () => {},
  } as Parameters<typeof drainRollingTrain>[1])
  assert.equal(r.status, 'YIELD_FAST_LANE')
  assert.equal(cycles, 0, 'no normal batch is claimed or gated ahead of the waiting fast lane')
  const free = acquireQueueLock(lockPath, 0) // the real flock drainRollingTrain took is free again
  assert.ok(free, 'the flock is released for the fast lane')
  free.release()
  assert.deepEqual(r.cycles, [])
})
