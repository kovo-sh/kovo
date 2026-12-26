/**
 * Sleep-free `kovo.settle` host poll (C55 W0-POLL): oracle-blind convergence over two consecutive identical
 * normalized digests with the full read series returned, the round-clock / registered-grace budget, and lease
 * yielding ONLY for rounds whose verdict does not read the origin quiesce window. Fake clock: no real sleeps.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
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
  type SettlePollResult,
  type SettlePollTimer,
  type SettleSample,
  type SettleSeriesRecord,
  type SettleStopRule,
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
const CONVERGE: SettleStopRule<SettleSample> = { kind: 'digest_convergence' }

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
    until: CONVERGE,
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
    until: CONVERGE,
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

test('digest keeps what JSON.parse folds: ids past 2^53 and repeated keys never fake convergence', async () => {
  const d = (body: string) => settleReadDigest({ status: 200, body })
  assert.notEqual(d('{"cursor":9007199254740992}'), d('{"cursor":9007199254740993}'))
  assert.notEqual(d('{"s":"queued","s":"done"}'), d('{"s":"done"}'))
  assert.notEqual(d('{"id":1}'), d('{"id":"1"}'))
  const poll = (bodies: readonly string[]) =>
    runSettlePoll({
      read: scriptedReads(bodies),
      project: identity,
      until: CONVERGE,
      budgetMs: PROVE_SETTLE_POLL_INTERVAL_MS * 3,
      signal: new AbortController().signal,
      timer: fakeTimer(),
      readsOriginQuiesceWindow: true,
      releaseLease: () => {},
      onCounter: undefined,
    })
  const moving = await poll([
    '{"c":9007199254740992}',
    '{"c":9007199254740993}',
    '{"c":1}',
    '{"c":2}',
  ])
  assert.equal(moving.outcome, 'budget_exhausted')
  const settled = await poll(['{"c":9007199254740993,"d":1}', '{"d":1,"c":9007199254740993}'])
  assert.equal(settled.outcome, 'converged')
  assert.equal(settled.reads.length, 2)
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
    until: CONVERGE,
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
    until: CONVERGE,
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
    const res: SettlePollResult<SettleSample> = await runSettlePoll({
      read: scriptedReads(['a', 'b', 'c', 'c'], events),
      project: identity,
      until: CONVERGE,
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
    until: CONVERGE,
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
    clock: new ProveRoundClock(liveHostRuntime),
    scriptSignal: new AbortController().signal,
    windowMs: undefined,
    readsOriginQuiesceWindow: false,
    releaseLease: () => released.push(1),
    until: CONVERGE,
    read: scriptedReads(['x', 'x']),
    project: identity,
    exchangeIdOf: s => s.body,
    settleSeries: [],
    onCounter: undefined,
  })
  assert.equal(res.budgetMs, 0)
  assert.equal(res.outcome, 'budget_exhausted')
  assert.equal(res.reads.length, 1)
  assert.deepEqual(released, [])
})

test('round entry: an armed clock clamps the window; a halted script signal stops the poll', async () => {
  const clock = new ProveRoundClock(liveHostRuntime)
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
      until: CONVERGE,
      read: scriptedReads(['x']),
      project: identity,
      exchangeIdOf: s => s.body,
      settleSeries: [],
      onCounter: undefined,
    })
    assert.equal(res.budgetMs, OOB_CUSTODY_GRACE_MAX_MS)
    assert.equal(res.outcome, 'aborted')
    assert.equal(res.reads.length, 0)
  } finally {
    clock.end()
  }
})

test('until: a queued job read twice never converges; the stop-hint ends the poll on the landed read', async () => {
  const timer = fakeTimer()
  const counters: string[] = []
  const tested: string[] = []
  const res = await runSettlePoll({
    read: scriptedReads(['{"state":"queued"}', '{"state":"queued"}', '{"state":"done"}', 'later']),
    project: identity,
    until: {
      kind: 'until',
      test: async s => {
        // A repeated body read inside `until` sees the same value every time (the read value is never consumed).
        tested.push(s.body, s.body)
        return (JSON.parse(s.body) as { state: string }).state === 'done'
      },
    },
    budgetMs: OOB_CUSTODY_GRACE_DEFAULT_MS,
    signal: new AbortController().signal,
    timer,
    readsOriginQuiesceWindow: true,
    releaseLease: () => {},
    onCounter: name => counters.push(name),
  })
  assert.equal(res.outcome, 'until_met')
  assert.deepEqual(
    res.reads.map(r => r.value.body),
    ['{"state":"queued"}', '{"state":"queued"}', '{"state":"done"}'],
  )
  // Digests stay recorded on an `until` poll (the identical queued pair did not stop it).
  assert.equal(res.reads[0]!.digest, res.reads[1]!.digest)
  assert.equal(tested.length, 6)
  assert.ok(counters.includes('coding_prove.settle.until_met'))
})

test('until: the window still bounds a stop-hint that never holds (budget cap, derived read count)', async () => {
  const res = await runSettlePoll({
    read: scriptedReads(['{"state":"queued"}']),
    project: identity,
    until: { kind: 'until', test: async () => false },
    budgetMs: settleBudgetMs(10 * OOB_CUSTODY_GRACE_MAX_MS, 3 * PROVE_SETTLE_POLL_INTERVAL_MS),
    signal: new AbortController().signal,
    timer: fakeTimer(),
    readsOriginQuiesceWindow: true,
    releaseLease: () => {},
    onCounter: undefined,
  })
  assert.equal(res.budgetMs, 3 * PROVE_SETTLE_POLL_INTERVAL_MS)
  assert.equal(res.outcome, 'budget_exhausted')
  assert.equal(res.reads.length, 4)
})

test('until: a throwing stop-hint propagates (fail closed) instead of ending the series as met', async () => {
  await assert.rejects(
    runSettlePoll({
      read: scriptedReads(['a']),
      project: identity,
      until: {
        kind: 'until',
        test: async () => {
          throw new TypeError('bad predicate')
        },
      },
      budgetMs: OOB_CUSTODY_GRACE_DEFAULT_MS,
      signal: new AbortController().signal,
      timer: fakeTimer(),
      readsOriginQuiesceWindow: true,
      releaseLease: () => {},
      onCounter: undefined,
    }),
    /bad predicate/,
  )
})

test('round entry: every finished series is sealed with its digested exchange ids, digests and outcome', async () => {
  const clock = new ProveRoundClock(liveHostRuntime)
  clock.arm(2 * OOB_CUSTODY_GRACE_MAX_MS, () => {})
  const ledger: SettleSeriesRecord[] = []
  try {
    for (const until of [CONVERGE, { kind: 'until', test: async () => true } as const]) {
      await runRoundSettlePoll({
        clock,
        scriptSignal: new AbortController().signal,
        windowMs: 0,
        until,
        readsOriginQuiesceWindow: true,
        releaseLease: () => {},
        read: scriptedReads(['ex-1']),
        project: identity,
        exchangeIdOf: s => `id:${s.body}`,
        settleSeries: ledger,
        onCounter: undefined,
      })
    }
  } finally {
    clock.end()
  }
  assert.deepEqual(
    ledger.map(s => [s.seriesId, s.exchangeIds, s.outcome, s.budgetMs, s.digests.length]),
    [
      ['settle-1', ['id:ex-1'], 'budget_exhausted', 0, 1],
      ['settle-2', ['id:ex-1'], 'until_met', 0, 1],
    ],
  )
  assert.equal(ledger[0]!.digests[0], settleReadDigest({ status: 200, body: 'ex-1' }))
  assert.ok(Object.isFrozen(ledger[0]) && Object.isFrozen(ledger[0]!.exchangeIds))
})
