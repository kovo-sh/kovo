/**
 * QA 90e24d0d1 (P2): a no-driver ticket waiter whose kicked sweeps report YIELD_FAST_LANE (an operator `--fast-lane`
 * holds the train) backs off exactly like LOCK_BUSY / IDLE instead of re-kicking every poll. Control: a DRAINED sweep
 * (progress) still re-kicks at once. Fake clock: every `sleep` advances virtual time, so the test is instant.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { waitForTicket, type Sweep, type WaitDeps } from '../scripts/lib/merge-train-dag-wait.mts'

const SHA = 'a'.repeat(40)
const POLL_MS = 50
const CAP_MS = 1_600

function run(sweepStatus: string, timeoutMs: number) {
  let now = 0
  let kicks = 0
  const sleeps: number[] = []
  const deps: WaitDeps<string> = {
    readTicket: () => ({ sha: SHA, state: 'queued', status: null, reason: '', logPath: null }),
    kick: async (): Promise<Sweep> => {
      kicks += 1
      now += 1 // a sweep takes wall time; keeps the DRAINED control finite
      return { status: sweepStatus }
    },
    redLock: () => null,
    sweepDriver: () => null,
    outcome: (_branch, status) => status,
    say: () => {},
    checkCode: () => {},
    now: () => now,
    sleep: async (ms: number) => {
      sleeps.push(ms)
      now += ms
    },
    lockTimeoutMs: timeoutMs,
    lockPollMs: POLL_MS,
    backoffCapMs: CAP_MS,
  }
  return waitForTicket('agents/x', SHA, deps).then((status) => ({ status, kicks, sleeps }))
}

test('YIELD_FAST_LANE sweeps grow the backoff like LOCK_BUSY (not one re-kick per poll)', async () => {
  const timeoutMs = 20_000
  const yieldRun = await run('YIELD_FAST_LANE', timeoutMs)
  assert.equal(yieldRun.status, 'STILL_QUEUED')
  // 50,100,200,400,800 then the 1600ms cap: ~16 kicks in 20s, versus 400 at one kick per 50ms poll.
  assert.deepEqual(yieldRun.sleeps.slice(0, 7), [50, 100, 200, 400, 800, 1_600, 1_600])
  assert.ok(yieldRun.kicks <= Math.ceil(timeoutMs / CAP_MS) + 6, `kicks=${yieldRun.kicks}`)
  const busyRun = await run('LOCK_BUSY', timeoutMs)
  assert.equal(yieldRun.kicks, busyRun.kicks)
})

test('unknown sweep statuses pause one poll; DRAINED (progress) re-kicks without sleeping', async () => {
  const unknown = await run('SOMETHING_NEW', 1_000)
  assert.ok(unknown.sleeps.length > 0 && unknown.sleeps.every((ms) => ms === POLL_MS))
  const drained = await run('DRAINED', 10)
  assert.deepEqual(drained.sleeps, [])
  assert.ok(drained.kicks >= 10)
})
