/**
 * @kernel Three Tier 1 false positives, each beside a real finding at the same boundary that must still confirm.
 *   - FP-36: a burst coalesced onto one commit (both requests answer `tx_3`) is no lost update; equal replies that only
 *     repeat the stale state, its version or its second still are one.
 *   - FP-37: a `mixed_op_race` twin sends the burst's own slots, one to one, by the burst's own actors, in every order.
 *   - FP-38: a latency step on the host's own `0 / u / 2u` schedule is no linear sleep; a noisy real sleep still is.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { settleCausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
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
  it('TP: equal replies that only repeat the stale state, its version or its second', () => {
    const pairs: readonly (readonly [string, readonly unknown[], unknown])[] = [
      ['updatedAt', ['2026-11-02T10:00:01Z', '2026-11-02T10:00:02Z'], '2026-11-02T10:00:07Z'],
      ['updatedAt', ['2026-11-02 10:00:01', '2026-11-02 10:00:02'], '2026-11-02 10:00:07'],
      [
        'at',
        ['Mon, 02 Nov 2026 10:00:01 GMT', 'Mon, 02 Nov 2026 10:00:02 GMT'],
        'Mon, 02 Nov 2026 10:00:07 GMT',
      ],
      ['at', [1793613601, 1793613602], 1793613607],
      ['display', ['$90.00', '$80.00'], '$90.00'],
      ['display', ['USD 90.00', 'USD 80.00'], 'USD 90.00'],
      ['spent', [10, 20], 10],
      ['used', ['10/100', '20/100'], '10/100'],
      ['version', [2, 3], 2],
      // The row was topped up again between the twins, so its version went on.
      ['version', [2, 3], 5],
      ['version', ['v2', 'v3'], 'v5'],
      ['etag', ['W/"2"', 'W/"3"'], 'W/"5"'],
      ['rev', ['2-9f86d081884c7d65', '3-60303ae22b998861'], '5-fd61a03af4f77d87'],
      ['hash', ['9f86d081884c7d659a2f', '60303ae22b998861bce3'], 'fd61a03af4f77d870fc2'],
      ['tier', ['tier_2', 'tier_3'], 'tier_2'],
    ]
    for (const [name, [s1, s2], b] of pairs) {
      const of = (balance: number, value: unknown) => ({ balance, [name]: value })
      lost({ serial: [[of(90, s1), of(80, s2)], 80], burst: [[of(90, b), of(90, b)], 90] })
    }
  })
  it('TP: a shared batch id beside replies that name their own commits', () => {
    const op = (id: number, batch: string) => ({ id, batch })
    const serial = [[op(1, 'batch_1'), op(2, 'batch_2')], 80] as const
    lost({ serial, burst: [[op(3, 'batch_3'), op(4, 'batch_3')], 90] })
  })
  it('TP: one shared id does not explain a burst that moved the balance twice', () => {
    lost({ serial: [tx('tx_1', 'tx_2', 'tx_3'), 70], burst: [tx('tx_4', 'tx_4', 'tx_4'), 80] })
  })
  it('FP: a random UUID that several replies share was minted once', () => {
    const id = (n: number) => `9b2e4c1${n}-7d5a-4f3b-8c6e-1a2b3c4d5e6f`
    coalesced({ serial: [tx(id(1), id(2)), 80], burst: [tx(id(3), id(3)), 90] })
    lost({ serial: [tx(id(1), id(2)), 80], burst: [tx(id(3), id(4)), 90] })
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
  it('known limit: a commit named by a bare number reads as a row version, so it still confirms', () => {
    lost({ serial: [tx(1, 2), 80], burst: [tx(3, 3), 90] })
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
  readonly token?: string
  readonly carrier?: string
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
          ...(slot.token === undefined ? {} : { [slot.carrier ?? 'authorization']: slot.token }),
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
  it('TP: the same actor signed in again on each equal fork, on any credential header', () => {
    const by = (token: string): readonly Slot[] => [
      { ...manager, token },
      { op: 'cancel', actor: 'manager', token },
    ]
    for (const carrier of ['authorization', 'x-access-token', 'x-api-key']) {
      const runs = [by('token-a'), by('token-b'), [...by('token-c')].reverse()] as const
      assert.equal(
        uncovered(
          runs[0].map(s => ({ ...s, carrier })),
          ...runs.slice(1).map(r => r.map(s => ({ ...s, carrier }))),
        ),
        false,
      )
    }
  })
})

type RaceRequest = Extract<
  Parameters<typeof settleCausalProofRequest>[0],
  { readonly family: 'mixed_op_race' }
>
const RACE_PINS = (
  JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-race-sender-state-review-fp.json', import.meta.url),
      'utf8',
    ),
  ) as { causalSealerPins: readonly { readonly id: string; readonly request: RaceRequest }[] }
).causalSealerPins

/** Settles a recorded race whose sender signed in again on each fork: one fresh token per run, on all its requests. */
function settleRenewed(pinId: string, carrier: string, tokens: readonly [string, string, string]) {
  const pin = RACE_PINS.find(p => p.id === pinId)
  assert.ok(pin, pinId)
  const { request } = pin
  // The recorded rounds send five requests per run: create, read, two assignments, read.
  assert.equal(request.ledger.length, 15)
  const ledger = request.ledger.map((x, i) => ({
    ...x,
    requestHeaders: { ...x.requestHeaders, [carrier]: tokens[Math.floor(i / 5)]! },
  }))
  return settleCausalProofRequest({ ...request, ledger })
}

describe('FP-37 a recorded race whose sender renews its token per run (@kernel)', () => {
  const HEX = [
    '3f9a1c7e5b2d4860a1c3e5f708192a3b',
    'c4d5e6f708192a3b4c5d6e7f8091a2b3',
    '7081a2b3c4d5e6f70918273645546372',
  ] as const
  const [a, b, c] = HEX
  const renewals = [
    ['authorization', [`Bearer ${a}`, `Bearer ${b}`, `Bearer ${c}`]],
    ['x-access-token', HEX],
  ] as const
  for (const [carrier, tokens] of renewals) {
    it(`TP: one attested actor with a fresh ${carrier} on each equal fork`, () => {
      const settled = settleRenewed('race-equal-senders-tp', carrier, tokens)
      assert.equal(settled.ok, true, JSON.stringify(settled))
    })
    it(`FP: another actor sent the burst, each run with its own ${carrier}`, () => {
      const settled = settleRenewed('race-burst-sent-by-another-actor-fp', carrier, tokens)
      if (settled.ok) assert.fail('confirmed')
      assert.match(JSON.stringify(settled.unsat), /sequential_order_uncovered/)
    })
  }
})

// --- FP-38: timing_dose -----------------------------------------------------------------------------------------

const ORDER = [0, 1, 2, 2, 0, 1, 1, 2, 0, 0, 2, 1, 1, 0, 2, 2, 1, 0]

type Noise = readonly (readonly number[])[]
const QUIET: Noise = [0, 1, 2].map(() => [4, 9, 6, 3, 8, 5])

/** Six interleaved trials per dose: `latency[i]` plus that dose's own noise, in send order. */
function timing(doses: readonly number[], latency: readonly number[], noise = QUIET) {
  const sent = [0, 0, 0]
  return evaluateTimingDose({
    mechanism: 'pg_sleep',
    baselineCarrier: '1',
    trials: ORDER.map((d, p) => ({
      seq: p + 1,
      doseSeconds: doses[d]!,
      latencyMs: latency[d]! + noise[d]![sent[d]!++]!,
      carrierArgs: [`1;SELECT pg_sleep(${doses[d]!})`],
      completed: true,
      status: 200,
      trialDeadlineMs: 60_000,
    })),
  })
}

describe('FP-38 a latency step is no sleep, a noisy sleep is one (@kernel)', () => {
  it('FP: a step at the first dose of the host schedule, flat or creeping up', () => {
    for (const top of [1001, 1010, 1100]) {
      const v = timing([0, 1, 2], [10, 1000, top])
      assert.equal(v.confirmed, false, String(top))
    }
  })
  it('TP: a real sleep with one stalled middle-dose trial', () => {
    const noise = [QUIET[0]!, [7, 4, 1200, 6, 9, 5], QUIET[2]!]
    assert.equal(timing([0, 1, 2], [20, 1020, 2020], noise).reasonCode, 'timing_dose_confirmed')
  })
  it('TP: a real sleep under load noise of at most half a second', () => {
    const noise = [
      [30, 210, 90, 150, 60, 120],
      [420, 60, 500, 390, 450, 480],
      [40, 90, 20, 60, 110, 70],
    ]
    assert.equal(timing([0, 1, 2], [20, 1020, 2020], noise).reasonCode, 'timing_dose_confirmed')
  })
  it('TP: a real sleep at a 10 ms unit, which the host may mint', () => {
    const noise = [
      [1, 2, 1, 2, 1, 2],
      [2, 1, 2, 1, 2, 1],
      [1, 2, 1, 2, 1, 2],
    ]
    const v = timing([0, 0.01, 0.02], [20, 30, 40], noise)
    assert.equal(v.reasonCode, 'timing_dose_confirmed')
  })
})
