// @kernel @fixes QA-D4B5D17C7-REPEATED-TRANSITION-REMOVAL
/**
 * QA d4b5d17c7 n7 (`findVerifiedRepeatedTransition`): a removal readback (stale-404 rule) must address the probe object,
 * and a whole readback binds the probe only under its target or an acted-on item (a parent ending in an id), never a
 * sibling item under a concrete ancestor. The rejecting pins confirmed on main; the clean twins still confirm.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessBusinessLogicImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const member: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
}

function st(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  status: number,
  json?: unknown,
  requestJson?: unknown,
): ImpactStep {
  return {
    id,
    arm,
    method,
    route: path.split('?')[0]!,
    pathAndQuery: path,
    status,
    actor: member,
    ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
    ...(requestJson === undefined ? {} : { requestJson }),
  }
}

interface Shape {
  readonly method: string
  readonly target: string
  readonly read: string
  readonly reads: readonly [unknown, unknown, unknown]
  readonly afterStatus: number
  readonly request: unknown
  readonly invariantFields?: readonly string[]
}

/** Two identical mutations bracketed by before / mid / after readbacks, then a host-recorded refusal of a third. */
function run(s: Shape) {
  const mut = (id: string, arm: ImpactStep['arm'], status: number) =>
    st(id, arm, s.method, s.target, status, { ok: true }, s.request)
  const [b0, b1, b2] = s.reads
  return assessBusinessLogicImpact({
    impactClass: 'business_logic',
    ...(s.invariantFields ? { invariantFields: [...s.invariantFields] } : {}),
    steps: [
      st('r0', 'control', 'GET', s.read, 200, b0),
      mut('t1', 'probe', 200),
      st('r1', 'control', 'GET', s.read, 200, b1),
      mut('t2', 'probe', 200),
      st('r2', 'control', 'GET', s.read, s.afterStatus, b2),
      mut('ctl', 'control', 409),
    ],
  })
}

const SHOP = '/api/shops/shp_101/wallets'
const state = (id: string, value: string) => ({ id, state: value })
const removal = (target: string, read: string, id: string): Shape => ({
  method: 'PATCH',
  target,
  read,
  reads: [state(id, 'active'), state(id, 'redeemed'), undefined],
  afterStatus: 404,
  request: { state: 'redeemed' },
  invariantFields: ['state'],
})

describe('findVerifiedRepeatedTransition: removal and whole readbacks bind the probe object', () => {
  test('a sibling item removed after its own first delta is not the probe object removal', () => {
    const r = run(removal(`${SHOP}/wal_7001`, `${SHOP}/wal_7002`, 'wal_7002'))
    assert.equal(r.evidence.repeatedTransition, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a sub-resource of the probe target removed is not the probe object removal', () => {
    const r = run(removal('/api/wallets/wal_7001', '/api/wallets/wal_7001/hold', 'hld_1'))
    assert.equal(r.evidence.repeatedTransition, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('R3-05: a sub-resource of the acted-on item removed under an action route is not the probe object removal', () => {
    const r = run({
      ...removal('/api/orders/ord_42/refund', '/api/orders/ord_42/hold', 'hld_1'),
      method: 'POST',
    })
    assert.equal(r.evidence.repeatedTransition, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a sibling item moving by equal numeric steps never binds the probe item', () => {
    const r = run({
      method: 'PATCH',
      target: `${SHOP}/wal_7001`,
      read: `${SHOP}/wal_7002`,
      reads: [
        { id: 'wal_7002', balance: 1000 },
        { id: 'wal_7002', balance: 400 },
        { id: 'wal_7002', balance: -200 },
      ],
      afterStatus: 200,
      request: { amount: 600 },
    })
    assert.equal(r.evidence.repeatedTransition, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  for (const coll of ['/api/gift-cards', '/v1/shops/shp_101/line_items']) {
    test(`R3-05: a slug collection (${coll}) above the probe item never scopes its sibling items`, () => {
      const r = run({
        method: 'PATCH',
        target: `${coll}/gc_7001`,
        read: `${coll}/gc_7002`,
        reads: [{ balance: 1000 }, { balance: 400 }, { balance: -200 }],
        afterStatus: 200,
        request: { amount: 600 },
      })
      assert.equal(r.evidence.repeatedTransition, false, r.reason)
      assert.equal(r.satisfied, false, r.reason)
    })
  }

  test('clean twin: the probe target itself removed after a first invariant delta', () => {
    const r = run(removal(`${SHOP}/wal_7001`, `${SHOP}/wal_7001`, 'wal_7001'))
    assert.equal(r.evidence.repeatedTransition, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })

  test('clean twin: a sub-resource of the acted-on item moving by equal steps', () => {
    const r = run({
      method: 'POST',
      target: '/api/wallets/acct_a/withdraw',
      read: '/api/wallets/acct_a/balance',
      reads: [{ balance: 1000 }, { balance: 400 }, { balance: -200 }],
      afterStatus: 200,
      request: { amount: 600 },
    })
    assert.equal(r.evidence.repeatedTransition, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })
})
