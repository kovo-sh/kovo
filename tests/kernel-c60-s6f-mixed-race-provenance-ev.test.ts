// @kernel
/**
 * C60-S6F (<1s, $0): `mixed_op_race` and `isBoundPeerDenial` order cited exchanges only through a sealed `EvidenceView`.
 *   - n8 (`protocol-state-mixed-race.ts`): a persisted-canary effect witness that rides a request header (a logged or
 *     reflected request id) proves request receipt, never the write's effect, so the arm is not isolated. Run, forged
 *     control and window ordering go through `view.order` (legacy host window: unstamped arms keep the seq rule).
 *   - n5 (`evidence-provenance.ts`): a peer denial must host-precede a mutating probe. Sequenced steps order through
 *     the view, a control still in flight on the host wall clock never credits, and once any cited step is sequenced
 *     an unsequenced control or probe is unordered. A wholly unsequenced citation set keeps the caller's order.
 * Pins: `tests/parity/corpus/r305-c60-s6f-mixed-race-and-peer-order-fp.json` (`c13Pins`, `peerOrderPins`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import { isBoundPeerDenial } from '../src/server/evidence-provenance.ts'
import {
  evaluateMixedOpRace,
  evaluateProtocolStateOracle,
  type MixedOpRaceInput,
  type ProtocolExchange,
  type ProtocolStateVerdict,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { type MixedRaceRun } from '../src/server/kernel/oracles/protocol-state-mixed-race.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'

const ORIGIN = 'https://app.example.test'
type Ex = ProtocolExchange & { readonly requestHeaders?: Readonly<Record<string, string>> }
type Span = readonly [number, number]

const ex = (
  exchangeId: string,
  seq: number,
  method: string,
  pathAndQuery: string,
  status: number,
  requestJson: unknown,
  responseJson: unknown,
  [startedAtMs, endedAtMs]: Span,
  requestHeaders?: Record<string, string>,
): Ex => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery,
  status,
  principalId: 'alice',
  credentialFingerprint: 'fp-alice',
  requestJson,
  responseJson,
  startedAtMs,
  endedAtMs,
  ...(requestHeaders ? { requestHeaders } : {}),
})

/** RACE-FRESH-STATE-FP: a run's own accepted setup minting a high-entropy state token, completed before its arms. */
const freshSetupOf = (batchId: string, seq: number, t: Span) => {
  const token = `fresh-${batchId}-state-token`
  const exchange = ex(`${batchId}-fresh`, seq, 'POST', '/api/v1/fresh-state', 201, {}, { token }, t)
  return { exchange, token }
}

const rejects = (v: ProtocolStateVerdict, code: string): void => {
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, `mixed_op_race_${code}`, v.reason)
}

// ---- n8: set-once nickname with a host-minted canary per arm (body, header, or both) ----
type Carrier = 'body' | 'header' | 'both'
const CP = ['kc-s6f-par-canary-01', 'kc-s6f-par-canary-02']
const CS = ['kc-s6f-ser-canary-01', 'kc-s6f-ser-canary-02']
const write = (id: string, seq: number, c: string, status: number, t: Span, carrier: Carrier) =>
  ex(
    id,
    seq,
    'POST',
    '/api/v1/profile/nickname',
    status,
    { nickname: carrier === 'header' ? 'neo' : c },
    status < 300 ? { ok: true } : { error: 'set' },
    t,
    carrier === 'body' ? undefined : { 'x-request-id': c },
  )
const audit = (id: string, seq: number, values: string[], t: Span) =>
  ex(id, seq, 'GET', '/api/v1/profile/activity', 200, undefined, { events: values }, t)

function setOnce(carrier: Carrier): MixedOpRaceInput {
  const parallel: MixedRaceRun = {
    batchId: 'par',
    freshStateId: 'fresh-par',
    freshSetup: freshSetupOf('par', 0, [900, 950]),
    arms: [0, 1].map(i => ({
      exchange: write(`p${i + 1}`, i + 1, CP[i]!, 200, [1000 + i, 1100 + i], carrier),
      witnessValue: CP[i]!,
      redemption: null,
    })),
    afterReadback: audit('p-rb', 3, CP, [1200, 1210]),
  }
  const serial: MixedRaceRun = {
    batchId: 'ser',
    freshStateId: 'fresh-ser',
    freshSetup: freshSetupOf('ser', 3, [1900, 1950]),
    arms: [
      {
        exchange: write('s1', 4, CS[0]!, 200, [2000, 2050], carrier),
        witnessValue: CS[0]!,
        redemption: null,
      },
      {
        exchange: write('s2', 5, CS[1]!, 409, [2100, 2150], carrier),
        witnessValue: CS[1]!,
        redemption: null,
      },
    ],
    afterReadback: audit('s-rb', 6, [CS[0]!], [2200, 2210]),
  }
  const transcript = [parallel, serial].flatMap(r => [
    ...r.arms.map(a => a.exchange),
    r.afterReadback!,
  ])
  return {
    invariant: 'count_exceeds_serial',
    allowedLimit: 1,
    witness: { kind: 'persisted_canary' },
    parallel,
    serial,
    transcript,
  }
}

describe('C60-S6F n8 mixed_op_race: header-borne witness and view-ordered arms (@kernel)', () => {
  it('clean twin: body-carried canaries persisted by both parallel writes confirm', () => {
    const v = evaluateMixedOpRace(setOnce('body'))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })
  it('a canary riding only a request header (logged request id) never witnesses the write', () => {
    rejects(evaluateMixedOpRace(setOnce('header')), 'probe_canary_not_isolated')
  })
  it('a body canary also echoed in a request header is not isolated', () => {
    rejects(evaluateMixedOpRace(setOnce('both')), 'probe_canary_not_isolated')
  })
  it('a witness reusing a run arm exchange id cannot be sealed: arm reuse', () => {
    const input = setOnce('body')
    const par = input.parallel as { afterReadback: Ex }
    par.afterReadback = { ...par.afterReadback, exchangeId: 'p1' }
    rejects(evaluateMixedOpRace(input), 'arm_reuse')
  })
  it('a readback that host-precedes a run arm is not a witness after the arms', () => {
    const input = setOnce('body')
    const par = input.parallel as { afterReadback: Ex }
    par.afterReadback = { ...par.afterReadback, seq: 0 }
    rejects(evaluateMixedOpRace(input), 'witness_not_after_arms')
  })
})

// ---- n5: viewer PATCH probe vs member PATCH peer denial on the exact object ----
const persona = (handle: string, role: string): ImpactStep['actor'] =>
  ({ handle, role, tenant: 'tenant-a', auth: 'bearer', sameSite: null }) as ImpactStep['actor']
const WRITE = { visibility: 'shared' }
const step = (
  id: string,
  arm: ImpactStep['arm'],
  handle: string,
  status: number,
  order: { seq?: number; startedAt?: number; endedAt?: number },
): ImpactStep => ({
  id,
  arm,
  method: 'PATCH',
  route: '/api/docs/:id',
  pathAndQuery: '/api/docs/doc_1',
  status,
  actor: persona(handle, handle.startsWith('member') ? 'member' : 'viewer'),
  json: status < 300 ? { ok: true } : { error: 'forbidden' },
  requestJson: WRITE,
  requestBody: JSON.stringify(WRITE),
  requestHeaders: {
    authorization: `Bearer ${handle}-qa-token`,
    'content-type': 'application/json',
  },
  responseHeaders: { 'content-type': 'application/json' },
  ...order,
})
const peer = (steps: ImpactStep[]): boolean => isBoundPeerDenial(steps[0]!, steps[1]!, steps)
const ctl = (o: Parameters<typeof step>[4]) => step('ctl', 'control', 'member_m', 403, o)
const prb = (o: Parameters<typeof step>[4]) => step('prb', 'probe', 'viewer_v', 200, o)

describe('C60-S6F n5 isBoundPeerDenial: host-ordered peer denial before a mutating probe (@kernel)', () => {
  it('clean twins: a sequenced or wholly unsequenced control before the probe binds', () => {
    assert.equal(peer([ctl({ seq: 1 }), prb({ seq: 2 })]), true)
    assert.equal(peer([ctl({}), prb({})]), true)
    assert.equal(peer([ctl({ seq: 1, endedAt: 100 }), prb({ seq: 2, startedAt: 100 })]), true)
  })
  it('a control the host sequenced after the probe never binds, whatever the caller order', () => {
    assert.equal(peer([ctl({ seq: 9 }), prb({ seq: 2 })]), false)
  })
  it('an unsequenced control beside a sequenced probe (mixed order domains) is unordered', () => {
    assert.equal(peer([ctl({}), prb({ seq: 2 })]), false)
    assert.equal(peer([ctl({ seq: 1 }), prb({})]), false)
  })
  it('a control still in flight on the host wall clock when the probe started never binds', () => {
    assert.equal(peer([ctl({ seq: 1, endedAt: 150 }), prb({ seq: 2, startedAt: 120 })]), false)
  })
  it('a control outside the cited steps precedes nothing', () => {
    const p = prb({})
    assert.equal(isBoundPeerDenial(ctl({}), p, [p]), false)
  })
})

// The author's pin plus the independent R3-05 review pins (unsealable sequenced steps never fall back to caller order;
// an uncited writer aliasing a cited arm id stays vetoed under the id-only transcript skip; host seq beats caller order).
const PIN_CASES = [
  'r305-c60-s6f-mixed-race-and-peer-order-fp',
  'r305-c60-s6f-unsealable-sequenced-peer-order-fp',
  'r305-c60-s6f-transcript-alias-and-host-order-fp',
]
type PinCase = {
  side: string
  expected: { confirmed: boolean }
  c13Pins: { id: string; side: 'tp' | 'fp'; expectedRejectedBy?: string; input: unknown }[]
  peerOrderPins: { id: string; side: 'tp' | 'fp'; steps: ImpactStep[] }[]
}

describe('C60-S6F R3-05 corpus pins (@kernel)', () => {
  for (const id of PIN_CASES) {
    it(`${id}: every FP pin rejects and every clean twin confirms`, () => {
      const file = join(import.meta.dirname, 'parity', 'corpus', `${id}.json`)
      const c = JSON.parse(readFileSync(file, 'utf8')) as PinCase
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      for (const pins of [c.c13Pins, c.peerOrderPins]) {
        assert.ok(pins.some(p => p.side === 'tp') && pins.some(p => p.side === 'fp'))
      }
      for (const p of c.c13Pins) {
        const v = evaluateProtocolStateOracle(p as never)
        if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
        else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      }
      for (const p of c.peerOrderPins) assert.equal(peer(p.steps), p.side === 'tp', p.id)
    })
  }
})
