/**
 * The causal producer kit (`causal/producer-kit.ts`, <1s): a scoped miss unwinds to its own typed outcome only, each
 * clock axis reads its own span (unstamped fails closed), and an arming is counted and settled on the real kernel.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createKernel, type MixedOpRaceCausalRequest } from '../src/server/kernel/index.ts'
import {
  armWith,
  armWithAsync,
  type CausalKisCore,
  clockSpanOf,
  type ProducerMiss,
  settleCausalArming,
  unarmed,
} from '../src/server/verify/coding-prove/causal/producer-kit.ts'
import {
  nextHostTick,
  recordHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'

describe('armWith', () => {
  it('a miss deep in a walk is the typed outcome; a held walk is its own outcome', () => {
    const arm = (xs: readonly number[]) =>
      armWith((miss: ProducerMiss<'negative'>) => ({
        kind: 'armed' as const,
        roots: xs.map(x => (x < 0 ? miss('negative') : Math.sqrt(x))),
      }))
    assert.deepEqual(arm([4, -1]), { kind: 'unarmed', reason: 'negative' })
    assert.deepEqual(arm([4, 9]), { kind: 'armed', roots: [2, 3] })
  })

  it('any other error, and an outer scope miss, pass through the inner scope untouched', async () => {
    const boom = new TypeError('host fault')
    const fault = () => {
      throw boom
    }
    assert.throws(() => armWith(fault), boom)
    await assert.rejects(
      armWithAsync(async () => fault()),
      boom,
    )
    const out = await armWithAsync((outer: ProducerMiss<'outer'>) =>
      armWithAsync(async (_inner: ProducerMiss<'inner'>) => outer('outer')),
    )
    assert.deepEqual(out, { kind: 'unarmed', reason: 'outer' })
  })
})

describe('clockSpanOf', () => {
  it('sensor_ns reads a stamped exchange on one epoch in host order; an undispatched one binds no span', () => {
    const state = { ...newRoundExecLedgers() } as unknown as RoundState
    const [sent, done] = [nextHostTick(state), nextHostTick(state)]
    recordHostOrder(state, 'x1', sent, done)
    const span = clockSpanOf.sensor_ns(state, 'x1')
    assert.ok(span !== null && BigInt(span.sentNs) <= BigInt(span.doneNs))
    assert.equal(clockSpanOf.sensor_ns(state, 'never-dispatched'), null)
    assert.equal(clockSpanOf.browser_ms(state, 'never-dispatched'), null)
  })

  it('host_ms needs both stamps of the row', () => {
    const row = { exchangeId: 'x1', startedAtMs: 5, endedAtMs: 9 } as Parameters<
      typeof clockSpanOf.host_ms
    >[0]
    assert.deepEqual(clockSpanOf.host_ms(row), {
      exchangeId: 'x1',
      startedAtMs: 5,
      endedAtMs: 9,
    })
    assert.equal(clockSpanOf.host_ms({ ...row, endedAtMs: null }), null)
  })
})

describe('settleCausalArming', () => {
  const run = () => {
    const counters: string[] = []
    const taps: unknown[] = []
    const core = {
      kernel: createKernel(),
      kernelSnapshots: { kind: 'bound', onCausalProofEvaluated: (r: unknown) => taps.push(r) },
      onCounter: (name: string) => counters.push(name),
    } as unknown as CausalKisCore
    return { core, counters, taps }
  }
  const tally = { scope: 'causal_race', refusal: 'vetoed' } as const

  it('an unarmed round is counted by reason and never reaches the kernel', () => {
    const { core, counters, taps } = run()
    const miss = unarmed('burst_run_not_unique')
    assert.equal(settleCausalArming(core, tally, miss), miss)
    assert.deepEqual(counters, ['coding_prove.causal_race.unarmed.burst_run_not_unique'])
    assert.deepEqual(taps, [])
  })

  it('an armed request the kernel refuses is tapped, counted and relayed verbatim', () => {
    const { core, counters, taps } = run()
    const readback = (id: string, tick: number) => ({ kind: 'truncated', id, tick }) as const
    const empty = {
      runId: 'r0',
      freshStateId: 's0',
      baseline: readback('b', 1),
      slots: [],
      settled: readback('a', 2),
    }
    const request: MixedOpRaceCausalRequest = {
      family: 'mixed_op_race',
      ledger: [],
      racers: ['x1', 'x2'],
      twins: [],
      race: {
        invariant: { kind: 'single_winner', burst: empty, sequential: [] },
        stateCustody: { kind: 'forked_equal' },
        barrierOverlap: { kind: 'host_barrier', releaseTick: 1 },
        otherWrites: [],
      },
      premises: [],
    }
    const settled = settleCausalArming(core, tally, { kind: 'armed', request })
    assert.ok(settled.kind === 'settled' && !settled.result.ok)
    assert.deepEqual(counters, [`coding_prove.causal_race.vetoed.${settled.result.rejectCode}`])
    assert.deepEqual(taps, [request])
  })
})
