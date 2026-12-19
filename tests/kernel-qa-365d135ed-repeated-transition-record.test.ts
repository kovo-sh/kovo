// @kernel @fixes QA-365D135ED-REPEATED-TRANSITION-RECORD
/**
 * QA 365d135ed n13 (`findVerifiedRepeatedTransition`): the before / mid / after readbacks must bind the probe record.
 * A collection readback diffs only the probe's own-id row (`probeView`), so a sibling row that moves by equal steps
 * around two probe mutations never reads as the probe object's repeated double effect. The rejecting pin confirmed on
 * main; the clean twins (the probe's own row, the acted-on item) still confirm.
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

const W = '/api/wallets'
const rows = (own: number, sibling: number) => [
  { id: 'w-1', balance: own },
  { id: 'w-2', balance: sibling },
]

/** Two identical deposits on `w-1` bracketed by readbacks, then a host-recorded refusal of a third. */
function run(
  read: (id: string, own: number, sibling: number) => ImpactStep,
  ownMoves: boolean,
  target = `${W}/w-1/deposit`,
) {
  const own = (n: number) => (ownMoves ? n : 0)
  const deposit = (id: string, arm: ImpactStep['arm'], status: number, json: unknown) =>
    st(id, arm, 'POST', target, status, json, { amount: 10 })
  return assessBusinessLogicImpact({
    impactClass: 'business_logic',
    invariantFields: ['balance'],
    steps: [
      read('r0', own(0), 0),
      deposit('t1', 'probe', 200, { ok: true }),
      read('r1', own(10), 10),
      deposit('t2', 'probe', 200, { ok: true }),
      read('r2', own(20), 20),
      deposit('ctl', 'control', 409, { error: 'limit' }),
    ],
  })
}

const collection = (id: string, own: number, sibling: number) =>
  st(id, 'control', 'GET', W, 200, rows(own, sibling))
const item = (id: string, own: number) =>
  st(id, 'control', 'GET', `${W}/w-1`, 200, { id: 'w-1', balance: own })

describe('findVerifiedRepeatedTransition: readbacks bind the probe record', () => {
  test('a sibling collection row moving by equal steps is not the probe object repeated transition', () => {
    const r = run(collection, false)
    assert.equal(r.evidence.repeatedTransition, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('clean twin: the probe own-id collection row moves by equal steps', () => {
    const r = run(collection, true)
    assert.equal(r.evidence.repeatedTransition, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })

  test('clean twin: the acted-on item readback moves by equal steps', () => {
    const r = run(item, true)
    assert.equal(r.evidence.repeatedTransition, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })

  // R3-05 review: a whole read binds only at / below the probe target or its concrete parent.
  const A = '/api/accounts/acct_a1'
  test('an ancestor read embedding the collection never binds the probe row', () => {
    const embed = (id: string, own: number, sib: number) =>
      st(id, 'control', 'GET', A, 200, { id: 'acct_a1', wallets: rows(own, sib) })
    const r = run(embed, false, `${A}/wallets/w-1/deposit`)
    assert.equal(r.evidence.repeatedTransition, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a sibling item of the same route family never binds the probe item', () => {
    const sib = (id: string, _own: number, n: number) =>
      st(id, 'control', 'GET', `${W}/wal-0002`, 200, { id: 'wal-0002', balance: n })
    const r = run(sib, false, `${W}/wal-0001/deposit`)
    assert.equal(r.evidence.repeatedTransition, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('clean twin: a sibling sub-resource under the concrete acted-on parent', () => {
    const bal = (id: string, own: number) =>
      st(id, 'control', 'GET', `${W}/acct_a/balance`, 200, { balance: own })
    const r = run(bal, true, `${W}/acct_a/deposit`)
    assert.equal(r.evidence.repeatedTransition, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })
})
