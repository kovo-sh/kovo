/**
 * Sleep-free `kovo.settle` host poll (C55 W0-POLL): oracle-blind convergence over two consecutive identical
 * normalized digests with the full read series returned, the round-clock / registered-grace budget, and lease
 * yielding ONLY for rounds whose verdict does not read the origin quiesce window. Fake clock: no real sleeps.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  OOB_CUSTODY_GRACE_DEFAULT_MS,
  OOB_CUSTODY_GRACE_MAX_MS,
  PROVE_SETTLE_POLL_INTERVAL_MS,
} from '../src/server/run-safety-budgets.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { runRoundSettlePoll } from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import {
  runSettlePoll,
  type SettlePollTimer,
  type SettleSample,
  settleBudgetMs,
  settleReadDigest,
} from '../src/server/verify/coding-prove/prove-settle-poll.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

interface FakeTimer extends SettlePollTimer {
  readonly waits: number[]
  readonly events: string[]
}

function fakeTimer(events: string[] = []): FakeTimer {
  let t = 1_000
  const waits: number[] = []
  return {
    waits,
    events,
    now: () => t,
    wait: async ms => {
      events.push('wait')
      waits.push(ms)
      t += ms
    },
  }
}

function scriptedReads(bodies: readonly string[], events: string[] = []) {
  let i = 0
  return async (): Promise<SettleSample> => {
    events.push('read')
    const body = bodies[Math.min(i, bodies.length - 1)]!
    i += 1
    return { status: 200, body }
  }
}

const identity = (s: SettleSample): SettleSample => s

test('converges on two consecutive identical normalized digests and returns the full series', async () => {
  const timer = fakeTimer()
  const counters: string[] = []
  const res = await runSettlePoll({
    read: scriptedReads([
      '{"state":"queued"}',
      '{"state":"running"}',
      '{"b":2,"state":"done"}',
      '{"state":"done","b":2}',
    ]),
    project: identity,
    budgetMs: OOB_CUSTODY_GRACE_DEFAULT_MS,
    signal: new AbortController().signal,
    timer,
    readsOriginQuiesceWindow: true,
    releaseLease: () => assert.fail('a quiesce-window round never yields its lease'),
    onCounter: name => counters.push(name),
  })
  assert.equal(res.outcome, 'converged')
  // Pre-convergence reads are kept; key order does not break structural convergence.
  assert.deepEqual(
    res.reads.map(r => r.value.body),
    [
      '{"state":"queued"}',
      '{"state":"running"}',
      '{"b":2,"state":"done"}',
      '{"state":"done","b":2}',
    ],
  )
  assert.deepEqual(
    res.reads.map(r => r.atMs),
    [0, 1, 2, 3].map(i => i * PROVE_SETTLE_POLL_INTERVAL_MS),
  )
  assert.deepEqual(
    timer.waits,
    [1, 2, 3].map(() => PROVE_SETTLE_POLL_INTERVAL_MS),
  )
  assert.ok(counters.includes('coding_prove.settle.converged'))
})

test('a non-repeating digest (A, B, A) never converges: only CONSECUTIVE reads count', async () => {
  const res = await runSettlePoll({
    read: scriptedReads(['A', 'B', 'A', 'B', 'A', 'B']),
    project: identity,
    budgetMs: PROVE_SETTLE_POLL_INTERVAL_MS * 3,
    signal: new AbortController().signal,
    timer: fakeTimer(),
    readsOriginQuiesceWindow: true,
    releaseLease: () => {},
    onCounter: undefined,
  })
  assert.equal(res.outcome, 'budget_exhausted')
  assert.equal(res.reads.length, 4)
})

test('digest is oracle-blind but status- and value-sensitive', () => {
  const d = (status: number, body: string) => settleReadDigest({ status, body })
  assert.equal(d(200, '{"a":1,"b":[1,2]}'), d(200, '{ "b": [1,2], "a": 1 }'))
  assert.notEqual(d(200, '{"b":[1,2]}'), d(200, '{"b":[2,1]}'))
  assert.notEqual(d(200, '{"a":1}'), d(404, '{"a":1}'))
  assert.notEqual(d(200, 'ok'), d(200, '"ok"'))
})

test('budget: default window = OOB custody grace, clamped to the max grace and the round remaining time', () => {
  assert.equal(
    settleBudgetMs(undefined, 10 * OOB_CUSTODY_GRACE_MAX_MS),
    OOB_CUSTODY_GRACE_DEFAULT_MS,
  )
  assert.equal(
    settleBudgetMs(10 * OOB_CUSTODY_GRACE_MAX_MS, 10 * OOB_CUSTODY_GRACE_MAX_MS),
    OOB_CUSTODY_GRACE_MAX_MS,
  )
  assert.equal(settleBudgetMs(undefined, 1_234), 1_234)
  assert.equal(settleBudgetMs(5_000, undefined), 0)
  assert.throws(() => settleBudgetMs(-1, 1_000), RangeError)
  assert.throws(() => settleBudgetMs(Number.NaN, 1_000), RangeError)
})

test('respects the deadline on a fake clock: read count derives from budget / interval, never real sleeps', async () => {
  const timer = fakeTimer()
  let n = 0
  const started = Date.now()
  const res = await runSettlePoll({
    read: async () => ({ status: 200, body: String(n++) }),
    project: identity,
    budgetMs: OOB_CUSTODY_GRACE_MAX_MS,
    signal: new AbortController().signal,
    timer,
    readsOriginQuiesceWindow: true,
    releaseLease: () => {},
    onCounter: undefined,
  })
  assert.equal(res.outcome, 'budget_exhausted')
  assert.equal(res.reads.length, OOB_CUSTODY_GRACE_MAX_MS / PROVE_SETTLE_POLL_INTERVAL_MS + 1)
  assert.ok(res.reads.at(-1)!.atMs <= OOB_CUSTODY_GRACE_MAX_MS)
  checkPerfBudget({
    file: import.meta.filename,
    name: 'fake-clock-poll',
    ms: Date.now() - started,
    budgetMs: 1_000,
  })
})

test('a frozen fake clock still terminates on the derived read count', async () => {
  let n = 0
  const res = await runSettlePoll({
    read: async () => ({ status: 200, body: String(n++) }),
    project: identity,
    budgetMs: PROVE_SETTLE_POLL_INTERVAL_MS * 4,
    signal: new AbortController().signal,
    timer: { now: () => 0, wait: async () => {} },
    readsOriginQuiesceWindow: true,
    releaseLease: () => {},
    onCounter: undefined,
  })
  assert.equal(res.outcome, 'budget_exhausted')
  assert.equal(res.reads.length, 5)
})

test('yields the origin lease before every wait ONLY when the round does not read the quiesce window', async () => {
  for (const readsWindow of [false, true]) {
    const events: string[] = []
    const res = await runSettlePoll({
      read: scriptedReads(['a', 'b', 'c', 'c'], events),
      project: identity,
      budgetMs: OOB_CUSTODY_GRACE_DEFAULT_MS,
      signal: new AbortController().signal,
      timer: fakeTimer(events),
      readsOriginQuiesceWindow: readsWindow,
      releaseLease: () => events.push('release'),
      onCounter: undefined,
    })
    assert.equal(res.outcome, 'converged')
    const expected = readsWindow
      ? ['read', 'wait', 'read', 'wait', 'read', 'wait', 'read']
      : ['read', 'release', 'wait', 'read', 'release', 'wait', 'read', 'release', 'wait', 'read']
    assert.deepEqual(events, expected, `readsOriginQuiesceWindow=${readsWindow}`)
  }
})

test('abort stops the poll before the next read and keeps the recorded series', async () => {
  const ac = new AbortController()
  const timer = fakeTimer()
  const res = await runSettlePoll({
    read: scriptedReads(['a', 'b', 'c']),
    project: identity,
    budgetMs: OOB_CUSTODY_GRACE_DEFAULT_MS,
    signal: ac.signal,
    timer: { now: timer.now, wait: async (ms, s) => (await timer.wait(ms, s), ac.abort()) },
    readsOriginQuiesceWindow: false,
    releaseLease: () => {},
    onCounter: undefined,
  })
  assert.equal(res.outcome, 'aborted')
  assert.equal(res.reads.length, 1)
})

test('round entry: budget comes from the round clock (unarmed clock => one read, no wait)', async () => {
  const released: number[] = []
  const res = await runRoundSettlePoll({
    clock: new ProveRoundClock(),
    scriptSignal: new AbortController().signal,
    windowMs: undefined,
    readsOriginQuiesceWindow: false,
    releaseLease: () => released.push(1),
    read: scriptedReads(['x', 'x']),
    project: identity,
    onCounter: undefined,
  })
  assert.equal(res.budgetMs, 0)
  assert.equal(res.outcome, 'budget_exhausted')
  assert.equal(res.reads.length, 1)
  assert.deepEqual(released, [])
})

test('round entry: an armed clock clamps the window; a halted script signal stops the poll', async () => {
  const clock = new ProveRoundClock()
  clock.arm(2 * OOB_CUSTODY_GRACE_MAX_MS, () => {})
  try {
    const halted = new AbortController()
    halted.abort()
    const res = await runRoundSettlePoll({
      clock,
      scriptSignal: halted.signal,
      windowMs: 10 * OOB_CUSTODY_GRACE_MAX_MS,
      readsOriginQuiesceWindow: true,
      releaseLease: () => {},
      read: scriptedReads(['x']),
      project: identity,
      onCounter: undefined,
    })
    assert.equal(res.budgetMs, OOB_CUSTODY_GRACE_MAX_MS)
    assert.equal(res.outcome, 'aborted')
    assert.equal(res.reads.length, 0)
  } finally {
    clock.end()
  }
})
