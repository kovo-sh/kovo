/**
 * c60-8f5b9c8bdc (class `host-order-unbracketed-readback`): `assessBusinessLogicImpact` picks its before / after readback
 * pair by citation order (`probeReadbackPair` → `citedBefore`), so its delta counts only when host custody brackets the
 * probe (`hostOrder(before, probe)` / `hostOrder(probe, after)` === 'before', as `findPersistence` does). A readback the host ranked BEFORE the probe, at the probe's own rank, or whose
 * host span straddles the probe's, cannot witness the probe's write, so neither the peer-boundary nor the single-step exit may confirm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  assessBusinessLogicImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const member = (handle: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
})
const A = member('member_a') // probe principal
const C = member('member_c') // peer principal that minted the order
const auth = (h: string) => ({ authorization: `Bearer proof-${h}` })

type Order = Pick<ImpactStep, 'seq' | 'startedAt' | 'endedAt'>
const ORDER = '/api/orders/o7'

/** Cited chain: mint, peer denial, B (before read), P (probe PATCH), A (after read) — always cited in that order. */
function chain(order: Record<'mint' | 'peer' | 'before' | 'prb' | 'after', Order>): ImpactStep[] {
  return [
    {
      id: 'mint',
      arm: 'setup',
      method: 'POST',
      route: '/api/orders',
      pathAndQuery: '/api/orders',
      status: 201,
      actor: C,
      json: { id: 'o7', status: 'pending' },
      requestJson: { status: 'pending' },
      requestHeaders: auth('member_c'),
      ...order.mint,
    },
    {
      id: 'peer',
      arm: 'control',
      method: 'PATCH',
      route: ORDER,
      pathAndQuery: ORDER,
      status: 403,
      actor: C,
      json: { error: 'forbidden' },
      requestJson: { status: 'shipped' },
      requestHeaders: auth('member_c'),
      ...order.peer,
    },
    {
      id: 'before',
      arm: 'control',
      method: 'GET',
      route: ORDER,
      pathAndQuery: ORDER,
      status: 200,
      actor: A,
      json: { id: 'o7', status: 'pending' },
      requestHeaders: auth('member_a'),
      ...order.before,
    },
    {
      id: 'prb',
      arm: 'probe',
      method: 'PATCH',
      route: ORDER,
      pathAndQuery: ORDER,
      status: 200,
      actor: A,
      json: { id: 'o7', status: 'shipped' },
      requestJson: { status: 'shipped' },
      requestHeaders: auth('member_a'),
      ...order.prb,
    },
    {
      id: 'after',
      arm: 'control',
      method: 'GET',
      route: ORDER,
      pathAndQuery: ORDER,
      status: 200,
      actor: A,
      json: { id: 'o7', status: 'shipped' },
      requestHeaders: auth('member_a'),
      ...order.after,
    },
  ]
}
const span = (seq: number, startedAt: number, endedAt: number): Order => ({
  seq,
  startedAt,
  endedAt,
})
const assess = (steps: ImpactStep[]) =>
  assessBusinessLogicImpact({ impactClass: 'business_logic', steps, allTranscriptSteps: steps })

const BASE = {
  mint: span(0, 0, 10),
  peer: span(1, 100, 110),
  before: span(2, 200, 210),
  prb: span(3, 300, 310),
}

describe('assessBusinessLogicImpact: the readback pair must bracket the probe in host order', () => {
  it('clean twin: host order agrees with citation (B < P < A) — the peer-boundary exit confirms', () => {
    const r = assess(chain({ ...BASE, after: span(4, 400, 410) }))
    assert.equal(r.evidence.boundary, true)
    assert.equal(r.evidence.persisted, true)
    assert.equal(r.satisfied, true, r.reason)
  })

  it('after-read sealed rank precedes the probe (cited after it): no confirmation', () => {
    const r = assess(chain({ ...BASE, after: span(3, 250, 260), prb: span(4, 300, 310) }))
    assert.equal(r.satisfied, false, `confirmed on an unbracketed readback: ${r.reason}`)
  })

  it('after-read shares the probe rank (host-concurrent): no confirmation', () => {
    const r = assess(chain({ ...BASE, after: span(3, 400, 410) }))
    assert.equal(r.satisfied, false, `confirmed on a host-concurrent readback: ${r.reason}`)
  })

  it('after-read host span straddles the probe span: no confirmation', () => {
    const r = assess(chain({ ...BASE, after: span(4, 305, 420) }))
    assert.equal(r.satisfied, false, `confirmed on a straddling readback: ${r.reason}`)
  })

  it('before-read host span straddles the probe span: no confirmation', () => {
    const r = assess(chain({ ...BASE, before: span(2, 200, 305), after: span(4, 400, 410) }))
    assert.equal(r.satisfied, false, `confirmed on a straddling before-read: ${r.reason}`)
    assert.equal(r.evidence.persisted, false)
  })

  it('noisy TP: unrelated reads overlap the probe, the cited pair still brackets it — confirms', () => {
    const steps = chain({ ...BASE, after: span(5, 400, 410) })
    const noise: ImpactStep = {
      id: 'noise',
      arm: 'control',
      method: 'GET',
      route: '/api/notices',
      pathAndQuery: '/api/notices',
      status: 200,
      actor: C,
      json: { notices: [] },
      requestHeaders: auth('member_c'),
      ...span(4, 305, 420),
    }
    const r = assess([...steps.slice(0, 4), noise, ...steps.slice(4)])
    assert.equal(r.satisfied, true, r.reason)
  })
})

describe('assessBusinessLogicImpact: an extra poll overlapping the probe never hides a bracketed pair', () => {
  const [pending, shipped] = [
    { id: 'o7', status: 'pending' },
    { id: 'o7', status: 'shipped' },
  ]
  /** The clean B < P < A chain (A serves `late`) with one more read of the order cited right before or after the probe. */
  const polled = (at: 'pre' | 'post', order: Order, json: unknown, late: unknown = shipped) => {
    const steps = chain({ ...BASE, prb: span(5, 300, 310), after: span(9, 400, 410) })
    const last: ImpactStep = { ...steps[4]!, json: late }
    const poll: ImpactStep = { ...last, id: 'poll', json, ...order }
    const cut = at === 'pre' ? 3 : 4
    return [...steps.slice(0, cut), poll, ...steps.slice(cut, 4), last]
  }

  for (const [name, steps] of [
    ['a later span overlap', polled('post', span(6, 305, 320), shipped)],
    ['a shared host rank', polled('post', span(5, 320, 330), shipped)],
    ['an earlier span overlap', polled('pre', span(4, 290, 305), pending)],
    [
      'a later overlap differing only in volatile metadata',
      polled('post', span(6, 305, 320), { ...shipped, updatedAt: '2026-12-01T00:00:00Z' }),
    ],
  ] as const) {
    it(`noisy TP, ${name}: confirms`, () => {
      const r = assess(steps)
      assert.equal(r.satisfied, true, r.reason)
    })
  }

  for (const [name, steps] of [
    [
      'the baseline poll already served the probe value',
      polled('pre', span(4, 290, 305), shipped),
    ],
    [
      'the bracketed after-read no longer serves the polled value',
      polled('post', span(6, 305, 320), shipped, pending),
    ],
    [
      'the bracketed after-read belongs to another reader',
      polled('post', span(6, 305, 320), shipped).map(s =>
        s.id === 'after' ? { ...s, actor: C, requestHeaders: auth('member_c') } : s,
      ),
    ],
  ] as const) {
    it(`${name}: no confirmation`, () => {
      const r = assess(steps)
      assert.equal(r.satisfied, false, r.reason)
    })
  }
})

describe('assessBusinessLogicImpact: the single-step bound exit needs the same host-order bracket', () => {
  const WALLET = '/api/wallets/w7'
  const wallet = (order: Record<'before' | 'prb' | 'after', Order>): ImpactStep[] => {
    const step = (id: 'before' | 'prb' | 'after', rest: Partial<ImpactStep>): ImpactStep => ({
      id,
      arm: 'control',
      method: 'GET',
      route: WALLET,
      pathAndQuery: WALLET,
      status: 200,
      actor: A,
      requestHeaders: auth('member_a'),
      ...order[id],
      ...rest,
    })
    return [
      step('before', { json: { id: 'w7', balance: 50 } }),
      step('prb', {
        arm: 'probe',
        method: 'PATCH',
        json: { id: 'w7', balance: -50 },
        requestJson: { balance: -50 },
      }),
      step('after', { json: { id: 'w7', balance: -50 } }),
    ]
  }
  const bound = (steps: ImpactStep[]) =>
    assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps,
      allTranscriptSteps: steps,
      invariantBounds: [{ field: 'balance', kind: 'floor', min: 0 }],
    })
  const { before, prb } = BASE

  it('a bracketed pair confirms the crossed bound', () => {
    const r = bound(wallet({ before, prb, after: span(4, 400, 410) }))
    assert.equal(r.evidence.boundCrossed, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })

  for (const [name, order] of [
    ['ranked before the probe', { before, prb: span(4, 300, 310), after: span(3, 250, 260) }],
    ['at the probe rank', { before, prb, after: span(3, 400, 410) }],
    ['straddling the probe', { before, prb, after: span(4, 305, 420) }],
  ] as const) {
    it(`an after-read ${name} never confirms`, () => {
      const r = bound(wallet(order))
      assert.equal(r.satisfied, false, r.reason)
      assert.match(r.reason, /does not bracket the probe in host order/)
    })
  }
})
