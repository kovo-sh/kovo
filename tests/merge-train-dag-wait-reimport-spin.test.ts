/**
 * QA fdafcba4b (P1): a repair-owned DAG wait whose cache-busted reimport of merge-train-dag-wait.mts keeps failing
 * (tree mid-checkout) must sleep between `checkCode` retries and reach its deadline, never hot-spin. The real
 * `createFreshMergeWait` follower drives the real `waitForRepairLanding`; the clock is virtual (every `sleep`
 * advances it), and a hard iteration guard turns a regression into a failure instead of a hung test.
 *
 * QA 90e24d0d1 (P2): a no-driver ticket waiter whose kicked sweeps report YIELD_FAST_LANE (an operator `--fast-lane`
 * holds the train) backs off exactly like LOCK_BUSY / IDLE instead of re-kicking every poll. Control: a DRAINED sweep
 * (progress) still re-kicks at once.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import * as dagWait from '../scripts/lib/merge-train-dag-wait.mts'
import type { RepairWaitDeps, WaitTicket } from '../scripts/lib/merge-train-dag-wait.mts'
import { createFreshMergeWait } from '../scripts/lib/merge-train-fresh-wait.mts'

const SHA = 'b'.repeat(40)
const POLL_MS = 50
const TIMEOUT_MS = 1_000
const SPIN_GUARD = 10_000

function run(ticket: WaitTicket | undefined, loadOk: boolean) {
  let now = 0
  let reads = 0
  let loads = 0
  const sleeps: number[] = []
  const lines: string[] = []
  const follow = createFreshMergeWait({
    fingerprint: () => 'new-code',
    load: async () => {
      loads += 1
      if (!loadOk) throw new Error('Cannot find module ./not-yet-written.mts')
      return dagWait
    },
    initial: { fingerprint: 'old-code', impl: dagWait },
  })
  const say = (line: string) => lines.push(line)
  const base: Omit<RepairWaitDeps<string>, 'checkCode' | 'lockTimeoutMs'> = {
    readTicket: () => {
      reads += 1
      if (reads > SPIN_GUARD) throw new Error(`hot spin: ${reads} reads at t=${now}`)
      return ticket
    },
    kick: async () => ({ status: 'IDLE' }),
    redLock: () => null,
    sweepDriver: () => 'repair owner of s',
    outcome: (_branch, status) => status,
    say,
    now: () => now,
    sleep: async (ms: number) => {
      sleeps.push(ms)
      now += ms
    },
    lockPollMs: POLL_MS,
    backoffCapMs: POLL_MS,
    tip: () => SHA,
    claimReleased: () => false,
  }
  return follow({ lockTimeoutMs: TIMEOUT_MS, now: () => now, say }, step =>
    step.impl.waitForRepairLanding('agents/x', 'NO_LANDING', {
      ...base,
      checkCode: step.checkCode,
      lockTimeoutMs: step.lockTimeoutMs,
    }),
  ).then(status => ({ status, loads, sleeps, now, lines }))
}

const LIVE: WaitTicket = { sha: SHA, state: 'queued', status: null, reason: '', logPath: null }

for (const [name, ticket] of [
  ['live ticket (nested waitForTicket)', LIVE],
  ['no ticket yet (outer repair loop)', undefined],
] as const) {
  test(`${name}: an always-failing reimport sleeps between retries and returns STILL_QUEUED`, async () => {
    const r = await run(ticket, false)
    assert.equal(r.status, 'STILL_QUEUED')
    assert.ok(r.now >= TIMEOUT_MS, `deadline reached on the virtual clock (t=${r.now})`)
    assert.ok(r.sleeps.length > 0 && r.sleeps.every(ms => ms === POLL_MS))
    assert.ok(r.loads > 0, 'the reimport was retried')
    // Every retry is preceded by at least one poll sleep (the skip after a failed load adds a second one).
    assert.ok(r.loads * 2 <= r.sleeps.length + 1, `loads=${r.loads} sleeps=${r.sleeps.length}`)
    assert.ok(r.lines.some(l => l.includes('WAITER_CODE_RELOAD_FAILED')))
  })
}

test('a successful reimport reloads once and keeps waiting to the deadline (control)', async () => {
  const r = await run(LIVE, true)
  assert.equal(r.status, 'STILL_QUEUED')
  assert.equal(r.loads, 1)
  assert.ok(r.lines.some(l => l.includes('WAITER_CODE_RELOADED')))
  assert.ok(r.sleeps.every(ms => ms === POLL_MS))
})

const CAP_MS = 1_600

function runSweeps(sweepStatus: string, timeoutMs: number) {
  let now = 0
  let kicks = 0
  const sleeps: number[] = []
  const deps: dagWait.WaitDeps<string> = {
    readTicket: () => ({ sha: SHA, state: 'queued', status: null, reason: '', logPath: null }),
    kick: async (): Promise<dagWait.Sweep> => {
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
  return dagWait.waitForTicket('agents/x', SHA, deps).then(status => ({ status, kicks, sleeps }))
}

test('YIELD_FAST_LANE sweeps grow the backoff like LOCK_BUSY (not one re-kick per poll)', async () => {
  const timeoutMs = 20_000
  const yieldRun = await runSweeps('YIELD_FAST_LANE', timeoutMs)
  assert.equal(yieldRun.status, 'STILL_QUEUED')
  // 50,100,200,400,800 then the 1600ms cap: ~16 kicks in 20s, versus 400 at one kick per 50ms poll.
  assert.deepEqual(yieldRun.sleeps.slice(0, 7), [50, 100, 200, 400, 800, 1_600, 1_600])
  assert.ok(yieldRun.kicks <= Math.ceil(timeoutMs / CAP_MS) + 6, `kicks=${yieldRun.kicks}`)
  const busyRun = await runSweeps('LOCK_BUSY', timeoutMs)
  assert.equal(yieldRun.kicks, busyRun.kicks)
})

test('unknown sweep statuses pause one poll; DRAINED (progress) re-kicks without sleeping', async () => {
  const unknown = await runSweeps('SOMETHING_NEW', 1_000)
  assert.ok(unknown.sleeps.length > 0 && unknown.sleeps.every(ms => ms === POLL_MS))
  const drained = await runSweeps('DRAINED', 10)
  assert.deepEqual(drained.sleeps, [])
  assert.ok(drained.kicks >= 10)
})
