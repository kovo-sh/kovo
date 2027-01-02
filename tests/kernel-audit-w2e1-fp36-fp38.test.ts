/**
 * @kernel Three Tier 1 false positives, each beside a real finding at the same boundary that must still confirm.
 *   - FP-36: a burst coalesced onto one commit (both requests answer `tx_3`) is no lost update.
 *   - FP-37: a `mixed_op_race` twin sends the burst's own slots, one to one, by the burst's own senders, in every order.
 *   - FP-38: a latency step or a dose of a few milliseconds is no linear sleep.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  targetOrderUncovered,
  type MixedOpRaceEvidence,
} from '../src/server/kernel/causal/adapters/mixed-op-race-target-order.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  evaluateEconomicConservation,
  type EconomicConservationInput,
} from '../src/server/kernel/oracles/conservation.ts'
import { evaluateTimingDose } from '../src/server/kernel/oracles/timing-dose.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const ORIGIN = 'https://app-a.example.test'
const JSON_TYPE = { 'content-type': 'application/json' }

// --- FP-36: economic_conservation -------------------------------------------------------------------------------

type Reply = Readonly<Record<string, unknown>>
interface Round {
  /** Each twin's replies, then the balance it ends on. */
  readonly serial: readonly [readonly Reply[], number]
  readonly burst: readonly [readonly Reply[], number]
  readonly start?: number
  readonly amounts?: readonly number[]
  readonly committed?: string
  readonly headers?: (reply: Reply) => Readonly<Record<string, string>>
}

function conservation(r: Round) {
  const { start = 100, headers = () => ({}) } = r
  const seal = (id: string, seq: number, over: Partial<WitnessedWireExchange>) =>
    sealWitnessedWireExchange({
      hostWitness: createHostVerifiedExchangeWitness(id),
      seq,
      origin: ORIGIN,
      method: 'GET',
      path: '/api/wallet',
      status: 200,
      principal: 'buyer',
      credentialFingerprint: 'fp-buyer',
      responseHeaders: JSON_TYPE,
      ...over,
    })
  const twin = (t: string, seq: number, [replies, end]: Round['serial']) => {
    const read = (id: string, at: number, balance: number) =>
      seal(id, at, { responseBody: JSON.stringify({ wallet: { balance } }) })
    return {
      before: read(`${t}-before`, seq, start),
      mutations: replies.map((reply, i) =>
        seal(`${t}-m${i}`, seq + 1 + i, {
          method: 'POST',
          path: '/api/wallet/debit',
          requestHeaders: JSON_TYPE,
          requestBody: JSON.stringify({ amount: r.amounts?.[i] ?? 10 }),
          responseHeaders: { ...JSON_TYPE, ...headers(reply) },
          responseBody: JSON.stringify(reply),
        }),
      ),
      after: read(`${t}-after`, seq + 20, end),
    }
  }
  const input: EconomicConservationInput = {
    leafPath: 'json:$.wallet.balance',
    ...(r.committed === undefined ? {} : { committedAmountLeafPath: r.committed }),
    zeroInterveningMutations: true,
    serialTwin: twin('s', 1, r.serial),
    concurrentBurst: { ...twin('b', 100, r.burst), concurrency: r.burst[0].length },
  }
  return evaluateEconomicConservation(input)
}
const coalesced = (r: Round) => {
  const v = conservation(r)
  assert.deepEqual([v.confirmed, v.rejectedBy], [false, 'burst_insufficient_successes'], v.reason)
}
const lost = (r: Round) => {
  const v = conservation(r)
  assert.deepEqual([v.confirmed, v.subRule], [true, 'lost_update'], `${v.rejectedBy}: ${v.reason}`)
}
const tx = (...ids: readonly unknown[]): Reply[] => ids.map(txId => ({ txId }))

describe('FP-36 coalesced burst (@kernel)', () => {
  it('FP: one commit answered both requests', () => {
    coalesced({ serial: [tx('tx_1', 'tx_2'), 80], burst: [tx('tx_3', 'tx_3'), 90] })
  })
  it('TP: two commits moved the balance once', () => {
    lost({ serial: [tx('tx_1', 'tx_2'), 80], burst: [tx('tx_3', 'tx_4'), 90] })
  })
  it('TP: forked twins hand out the same ids, so ids repeat across twins', () => {
    lost({ serial: [tx('tx_1', 'tx_2'), 80], burst: [tx('tx_1', 'tx_2'), 90] })
  })
  it('FP: three replies name two commits and the balance moved twice; TP: it moved once', () => {
    const serial = [tx('tx_1', 'tx_2', 'tx_3'), 70] as const
    coalesced({ serial, burst: [tx('tx_4', 'tx_4', 'tx_5'), 80] })
    lost({ serial, burst: [tx('tx_4', 'tx_4', 'tx_5'), 90] })
  })
  it('TP: identical replies that only read the new balance are what a lost update answers', () => {
    const read = (...xs: number[]) => xs.map(newBalance => ({ newBalance }))
    lost({ serial: [read(90, 80), 80], burst: [read(90, 90), 90] })
  })
  it('FP: a sequence id that happens to equal a count is still an id', () => {
    const ids = (...xs: number[]) => xs.map(id => ({ id }))
    const unit = { start: 0, amounts: [1, 1] }
    coalesced({ ...unit, serial: [ids(1, 2), 2], burst: [ids(1, 1), 1] })
    lost({ ...unit, serial: [ids(1, 2), 2], burst: [ids(1, 2), 1] })
  })
  it('FP: a per-request trace header names no commit; a created Location does', () => {
    let n = 0
    const traced = { headers: () => ({ 'x-request-id': `r${(n += 1)}` }) }
    coalesced({ ...traced, serial: [tx('a', 'b'), 80], burst: [tx('c', 'c'), 90] })
    const located = (...ids: string[]) => ids.map(at => ({ ok: true, at }))
    const headers = (r: Reply) => ({ location: `/tx/${String(r['at'])}` })
    coalesced({ headers, serial: [located('1', '2'), 80], burst: [located('3', '3'), 90] })
    lost({ headers, serial: [located('1', '2'), 80], burst: [located('3', '4'), 90] })
  })
  it('a declared committed amount does not hide the coalesced reply', () => {
    const op = (txId: string, committed: number) => ({ txId, committed })
    const same = { committed: 'json:$.committed' }
    const serial = [[op('tx_1', 10), op('tx_2', 10)], 80] as const
    coalesced({ ...same, serial, burst: [[op('tx_3', 10), op('tx_3', 10)], 90] })
    lost({ ...same, serial, burst: [[op('tx_3', 10), op('tx_4', 10)], 90] })
    const mixed = { ...same, amounts: [10, 10, 25] }
    const three = [[op('tx_1', 10), op('tx_2', 10), op('tx_3', 25)], 55] as const
    coalesced({
      ...mixed,
      serial: three,
      burst: [[op('tx_4', 10), op('tx_4', 10), op('tx_5', 25)], 65],
    })
    lost({
      ...mixed,
      serial: three,
      burst: [[op('tx_4', 10), op('tx_6', 10), op('tx_5', 25)], 65],
    })
  })
  it('a reply leaf that only repeats its own request names no commit', () => {
    const op = (amount: number) => ({ amount, committed: amount })
    const r = { committed: 'json:$.committed', amounts: [10, 25] }
    lost({ ...r, serial: [[op(10), op(25)], 65], burst: [[op(10), op(25)], 90] })
  })
  it('known limit: replies that name no commit in either twin still confirm', () => {
    const ok = [{ ok: true }, { ok: true }]
    lost({ serial: [ok, 80], burst: [ok, 90] })
  })
})

// --- FP-37: mixed_op_race order coverage ------------------------------------------------------------------------

interface Slot {
  readonly op: 'approve' | 'cancel'
  readonly actor: string | null
  readonly bearer?: string
}

/** Whether the order coverage refuses a round whose runs each race one kept object on their own equal fork. */
function uncovered(burst: readonly Slot[], ...twins: readonly (readonly Slot[])[]): boolean {
  let tick = 0
  const runs = [burst, ...twins].map((run, r) =>
    run.map((slot, i) => {
      tick += 2
      return {
        exchangeId: `run${r}-slot${i}`,
        seq: tick,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: `/orders/7/${slot.op}`,
        actorPersona: slot.actor,
        status: i === 0 ? 200 : 409,
        requestHeaders: {
          ...JSON_TYPE,
          ...(slot.bearer === undefined ? {} : { authorization: `Bearer ${slot.bearer}` }),
        },
        requestBody: '{}',
        responseHeaders: JSON_TYPE,
        responseBody: '{"ok":true}',
        sentOrder: tick,
        doneOrder: tick + 1,
      }
    }),
  )
  const graph = buildEvidenceFactGraph({ exchanges: runs.flat() })
  const p = projectFactEvidence(graph.exchanges, sealLiveEvidenceView)
  assert.ok(p)
  const armsOf = (run: (typeof runs)[number]): CustodyArm[] =>
    run.map(({ exchangeId }) => {
      const fact = graph.exchangesById.get(exchangeId)
      const arm = fact === undefined ? null : p.arm(fact)
      assert.ok(arm, exchangeId)
      return arm
    })
  const unread = { kind: 'unobserved' }
  const readback = (run: (typeof runs)[number], r: number) => ({
    freshStateId: `fork:${r}`,
    baseline: unread,
    settled: unread,
    slots: run.map(x => ({ id: x.exchangeId, sentTick: x.sentOrder, doneTick: x.doneOrder })),
  })
  const [first, ...rest] = runs.map(readback)
  return targetOrderUncovered(p, {
    family: 'mixed_op_race',
    racers: armsOf(runs[0]!),
    twins: runs.slice(1).map(armsOf),
    race: {
      stateCustody: { kind: 'forked_equal' },
      invariant: { kind: 'state_invariant', burst: first, sequential: rest },
    },
    leafArms: [],
    ledgerWrites: [],
    premises: [],
  } as unknown as MixedOpRaceEvidence)
}

describe('FP-37 race twins send the burst slot for slot (@kernel)', () => {
  const manager: Slot = { op: 'approve', actor: 'manager' }
  const member: Slot = { op: 'approve', actor: 'member' }
  it('FP: the member never went first in a twin; TP: each actor did', () => {
    assert.equal(uncovered([manager, member], [manager, member], [manager, member]), true)
    assert.equal(uncovered([manager, member], [manager, member], [member, manager]), false)
  })
  it('FP: a twin swapped which actor sends which operation; TP: it kept them', () => {
    const cancels: Slot = { op: 'cancel', actor: 'member' }
    const swapped: readonly Slot[] = [
      { ...manager, actor: 'member' },
      { ...cancels, actor: 'manager' },
    ]
    assert.equal(uncovered([manager, cancels], swapped, [...swapped].reverse()), true)
    assert.equal(uncovered([manager, cancels], [manager, cancels], [cancels, manager]), false)
  })
  it('FP: [A, A, B] does not cover [B, B, A]; TP: the same multiplicity does', () => {
    const [a, b]: Slot[] = [manager, { op: 'cancel', actor: 'manager' }] as const
    assert.equal(uncovered([b!, b!, a!], [a!, a!, b!], [b!, a!, a!]), true)
    assert.equal(uncovered([b!, b!, a!], [b!, b!, a!], [a!, b!, b!]), false)
  })
  it('FP: with no attested actor another bearer token is another sender; TP: one token is one', () => {
    const by = (bearer: string): readonly Slot[] => [
      { op: 'approve', actor: null, bearer },
      { op: 'cancel', actor: null, bearer },
    ]
    const back = (run: readonly Slot[]) => [...run].reverse()
    assert.equal(uncovered(by('token-a'), by('token-b'), back(by('token-b'))), true)
    assert.equal(uncovered(by('token-a'), by('token-a'), back(by('token-a'))), false)
  })
})

// --- FP-38: timing_dose -----------------------------------------------------------------------------------------

const ORDER = [0, 1, 2, 2, 0, 1, 1, 2, 0, 0, 2, 1, 1, 0, 2, 2, 1, 0]

/** Six interleaved trials per dose at `latency[i]` plus up to `jitter` ms. */
function timing(doses: readonly number[], latency: readonly number[], jitter = 0) {
  return evaluateTimingDose({
    mechanism: 'pg_sleep',
    baselineCarrier: '1',
    trials: ORDER.map((d, p) => ({
      seq: p + 1,
      doseSeconds: doses[d]!,
      latencyMs: latency[d]! + jitter * (((p * 7) % 18) / 18),
      carrierArgs: [`1;SELECT pg_sleep(${doses[d]!})`],
      completed: true,
      status: 200,
      trialDeadlineMs: 60_000,
    })),
  })
}

describe('FP-38 every dose adds its own delay (@kernel)', () => {
  it('FP: a latency step that fits a line, with and without jitter', () => {
    for (const jitter of [0, 8]) {
      const v = timing([0, 0.8, 1.0], [10, 1000, 1001], jitter)
      assert.deepEqual([v.confirmed, v.reasonCode], [false, 'timing_dose_slope_out_of_bounds'])
    }
  })
  it('TP: a real sleep at the same doses', () => {
    assert.equal(timing([0, 0.8, 1.0], [10, 810, 1010], 8).reasonCode, 'timing_dose_confirmed')
  })
  it('FP: millisecond doses matched by millisecond jitter', () => {
    const v = timing([0, 0.001, 0.002], [5, 6, 7])
    assert.deepEqual([v.confirmed, v.reasonCode], [false, 'timing_dose_insufficient_doses'])
  })
  it('TP: short doses above the timer tick', () => {
    assert.equal(timing([0, 0.05, 0.1], [5, 55, 105], 8).reasonCode, 'timing_dose_confirmed')
  })
  it('FP: adjacent doses whose samples overlap, each clear of the zero dose', () => {
    const v = timing([0, 1, 1.05], [10, 1010, 1060], 400)
    assert.deepEqual([v.confirmed, v.reasonCode], [false, 'timing_dose_not_significant'])
  })
})
