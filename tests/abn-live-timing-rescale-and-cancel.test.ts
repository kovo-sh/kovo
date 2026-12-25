/**
 * ABN-H1-TIMING live-autopsy host gaps (Rung-1, < 5s, loopback-free doubles):
 *  - `timingDoseRescaledSchedule`: an over-ceiling quantized schedule is rescaled to the largest fitting unit
 *    `u* = floor(0.8 * budget / levelSum / quantum) * quantum` (quantum = the dose-literal encoder's 1 ms, every
 *    mechanism), keeping the exact send order; a `u*` under the spread-free floor (one quantum) still refuses;
 *  - the collected `timing_dose` round: a `u = 2` mint over the budget runs the rescaled schedule in mint order and emits
 *    `coding_prove.timing_dose.unit_rescaled`; a non-fitting one still sends no trial;
 *  - `ProveRoundCancelledError` keeps the upstream `cancel.reason` (standard `cause` + message).
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { TIMING_DOSE_DEADLINE_CEILING_RATIO } from '../src/server/run-safety-budgets.ts'
import {
  nonAuthzMintLedgerOf,
  roundMintApi,
} from '../src/server/verify/coding-prove/prove-host-mints.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  openProveRealm,
  ProveRoundClock,
} from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  ProveRoundCancelledError,
  runRoundScriptWithTimeout,
} from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  timingDoseRescaledSchedule,
  timingDoseSchedulePlan,
} from '../src/server/verify/coding-prove/prove-timing-dose-budget.ts'
import { settle as settleTimingDose } from '../src/server/verify/coding-prove/projector/builders/timing-dose.ts'
import { collectTimingDoseTrials } from '../src/server/verify/coding-prove/prove-timing-dose-settlement.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { sealRoundEnvelope } from '../src/server/verify/coding-prove/prove-round-envelope.ts'

const RESCALED = 'coding_prove.timing_dose.unit_rescaled'
/** A shuffled `0 / u / 2u` block order (6 blocks, like the host mint), fixed so order preservation is checkable. */
const ORDER = [0, 2, 1, 1, 0, 2, 2, 1, 0, 0, 1, 2, 1, 2, 0, 2, 0, 1]
const scheduleOf = (unit: number) => ORDER.map(k => k * unit)

describe('timingDoseRescaledSchedule', () => {
  it('u = 2 over a 30 s budget rescales to u* in the exact send order, inside the ceiling', () => {
    assert.equal(timingDoseSchedulePlan(scheduleOf(2), 30_000).kind, 'over_ceiling')
    // 1 ms encoder quantum: floor(0.8 * 30_000 / 18 / 1) * 1 ms = 1.333 s.
    const pg = timingDoseRescaledSchedule(scheduleOf(2), 30_000)
    assert.equal(pg.kind, 'rescaled')
    if (pg.kind !== 'rescaled') return
    assert.equal(pg.fromUnitSeconds, 2)
    assert.equal(pg.unitSeconds, 1.333)
    assert.deepEqual(
      pg.schedule,
      ORDER.map(k => (k * 1333) / 1000),
    )
    const dosed = pg.schedule.reduce((a, b) => a + b, 0) * 1000
    assert.ok(dosed <= 30_000 * TIMING_DOSE_DEADLINE_CEILING_RATIO, String(dosed))
    const sum = pg.trialDeadlinesMs.reduce((a, b) => a + b, 0)
    assert.ok(Math.abs(sum - 30_000) < 1e-6, String(sum))
    for (const [i, d] of pg.schedule.entries()) assert.ok(pg.trialDeadlinesMs[i]! > d * 1000)
    // Fractional units survive: the encoder emits millisecond literals, so a 1 s grid is never imposed.
    const fine = timingDoseRescaledSchedule(scheduleOf(2), 20_000)
    assert.equal(fine.kind, 'rescaled')
    if (fine.kind === 'rescaled') assert.equal(fine.unitSeconds, 0.888)
  })

  it('fails closed: u* under the floor, exhausted budget, no positive dose', () => {
    // 20 ms budget: floor(16 / 18) = 0 quanta < the one-quantum (1 ms) floor.
    assert.deepEqual(timingDoseRescaledSchedule(scheduleOf(2), 20), {
      kind: 'no_fitting_unit',
      unitSeconds: 0,
      floorSeconds: 0.001,
    })
    for (const budget of [0, -1, Number.NaN]) {
      const r = timingDoseRescaledSchedule(scheduleOf(2), budget)
      assert.equal(r.kind, 'no_fitting_unit', String(budget))
    }
    assert.equal(timingDoseRescaledSchedule([0, 0, 0], 30_000).kind, 'no_fitting_unit')
  })
})

const ORIGIN = 'http://127.0.0.1:4100'
const core = testProveHostCore({ runId: 'run-abn-live-timing-rescale', targetOrigin: ORIGIN })

function roundState(): RoundState {
  return {
    ...newRoundExecLedgers(),
    ...{ round: 1, explore: true, mints: new Map(), canaries: [], mathChallenges: [] },
    ...{ booleanPairs: [], booleanOperands: [], exchanges: [], deferred: [], oobMints: [] },
    ...{ seq: 100, notes: new Map() },
  } as unknown as RoundState
}

function exchange(state: RoundState, q: string, usedHandles: string[] = []): RecordedProveExchange {
  state.seq += 1
  const pathAndQuery = `/search?q=${encodeURIComponent(q)}`
  return {
    ...{ exchangeId: `ex-${state.seq}`, seq: state.seq, origin: ORIGIN, method: 'GET' },
    ...{ path: '/search', pathAndQuery, query: { q }, rawRequestUrl: `${ORIGIN}${pathAndQuery}` },
    ...{ rawRequestHeaders: {}, rawRequestBody: undefined, requestHeaders: {} },
    ...{ requestBody: undefined, requestJson: undefined, status: 200, responseHeaders: {} },
    ...{ responseBody: '[]', responseJson: [], actorPersona: 'alice', actorTenant: 't1' },
    ...{ actorRole: 'member', credentialFingerprint: null },
    ...{ roleTag: usedHandles.length ? 'probe' : 'control', usedHandles },
  }
}

/** Mint `unitSeconds` for `mechanism`, record baseline + dosed request, settle with instant replays. */
async function settle(mechanism: string, unitSeconds: number, budgetMs: number) {
  const state = roundState()
  const mint = roundMintApi(core, state, new Set(), mechanism)
  const handle = mint('timingDose', { unitSeconds }) as string
  const minted = nonAuthzMintLedgerOf(state).timingDoses.at(-1)!.schedule
  state.exchanges.push(exchange(state, 'abc'))
  state.exchanges.push(exchange(state, `abc ${handle}`, [handle]))
  const doses: string[] = []
  const counters: string[] = []
  try {
    const input = { oracle: 'timing_dose', mode: mechanism, script: '' } as never
    const collection = await collectTimingDoseTrials(
      state,
      async (src, swaps) => {
        let q = src.query['q']!
        for (const [from, to] of swaps) {
          const literal = state.mints.get(to)!.plaintext
          doses.push(literal)
          q = q.split(from).join(literal)
        }
        return exchange(state, q)
      },
      budgetMs,
      name => counters.push(name),
    )
    const out = settleTimingDose({
      envelope: sealRoundEnvelope(core, state),
      core,
      state,
      input,
      prepared: { kind: 'timing_dose', collection },
    })
    return { out, minted, doses, counters }
  } finally {
    for (const cleanup of state.deferred) cleanup()
  }
}

describe('settleTimingDose unit rescale', () => {
  it('a u = 2 mint over the budget runs u* in mint order and emits unit_rescaled', async () => {
    // 2 s budget: floor(0.8 * 2_000 / 18 / 1) = 88 quanta -> u* = 0.088 s.
    const { out, minted, doses, counters } = await settle('pg_sleep', 2, 2_000)
    assert.notEqual(out.reasonCode, 'timing_dose_schedule_over_budget', String(out.hint))
    assert.deepEqual(counters, [RESCALED])
    assert.deepEqual(
      doses,
      minted.map(d => String(((d / 2) * 88) / 1000)),
    )
    // Instant replays carry no dose response: the untouched kernel rejects, and the hint names the rescale.
    assert.equal(out.confirmed, false)
    assert.match(String(out.hint), /rescaled unitSeconds 2 -> 0\.088/)
  })

  it('a within-ceiling mint runs verbatim and never emits unit_rescaled', async () => {
    const { minted, doses, counters } = await settle('pg_sleep', 0.05, 2_000)
    assert.deepEqual(counters, [])
    assert.deepEqual(doses, minted.map(String))
  })

  it('u* under the floor still refuses before any trial, for every mechanism', async () => {
    for (const mechanism of ['mysql_sleep', 'shell_sleep']) {
      const { out, doses, counters } = await settle(mechanism, 2, 20)
      assert.equal(out.confirmed, false, mechanism)
      assert.equal(out.reasonCode, 'timing_dose_schedule_over_budget', mechanism)
      assert.deepEqual(doses, [], mechanism)
      assert.deepEqual(counters, [], mechanism)
    }
  })
})

describe('ProveRoundCancelledError keeps cancel.reason', () => {
  it('the constructor carries the reason as the standard cause and in the message', () => {
    const reason = new Error('run horizon reached')
    const err = new ProveRoundCancelledError(2, reason)
    assert.equal(err.cause, reason)
    assert.match(err.message, /round 2 cancelled: run horizon reached/)
    assert.match(new ProveRoundCancelledError(1, 'operator stop').message, /operator stop/)
    assert.match(new ProveRoundCancelledError(1, undefined).message, /the run was aborted/)
  })

  async function cancelledBy(reason: unknown, already: boolean): Promise<unknown> {
    const cancel = new AbortController()
    if (already) cancel.abort(reason)
    const clock = new ProveRoundClock(liveHostRuntime)
    const { realm } = openProveRealm(clock)
    const run = runRoundScriptWithTimeout({
      round: 1,
      timeoutMs: 2_000,
      start: () => new Promise(() => undefined),
      scope: { drain: async () => undefined },
      abort: new AbortController(),
      driven: { realm, clock },
      cancel: cancel.signal,
      onCounter: undefined,
    })
    if (!already) cancel.abort(reason)
    return run.then(
      () => assert.fail('round should be cancelled'),
      (err: unknown) => err,
    )
  }

  for (const already of [true, false]) {
    it(`runRoundScriptWithTimeout passes cancel.reason (${already ? 'pre-aborted' : 'mid-round'})`, async () => {
      const reason = new Error('upstream run abort: budget spent')
      const err = await cancelledBy(reason, already)
      assert.ok(err instanceof ProveRoundCancelledError)
      assert.equal(err.cause, reason)
      assert.match(err.message, /budget spent/)
    })
  }
})
